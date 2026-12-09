"""DNS and RDAP domain enrichment for ClipSecure (Phase 4).

Uses only the Python standard library with strict domain validation,
private/loopback/link-local IP blocking, strict timeouts, and bounded responses.
"""

from datetime import datetime, timezone
import ipaddress
import json
import re
import socket
import threading
import time
from typing import Any
from urllib.parse import urlsplit
import urllib.error
import urllib.request

DNS_TIMEOUT_SECONDS = 2.0
RDAP_TIMEOUT_SECONDS = 3.0
MAX_RDAP_BYTES = 512 * 1024
MAX_IP_RESULTS = 20
MAX_REDIRECTS = 2
BOOTSTRAP_TTL_SECONDS = 24 * 60 * 60
IANA_RDAP_BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"

_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    r"(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)
_BLOCKED_SUFFIXES = (".local", ".internal", ".localhost", ".localdomain", ".arpa")

_bootstrap_lock = threading.Lock()
_bootstrap_cache: dict[str, Any] = {"fetched_at": 0.0, "services": None}


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def is_public_ip(ip_str: str) -> bool:
    """Return True only if ip_str is a globally routable public IP address."""
    if not isinstance(ip_str, str) or not ip_str.strip():
        return False
    cleaned = ip_str.split("%", 1)[0].strip()
    try:
        addr = ipaddress.ip_address(cleaned)
    except ValueError:
        return False

    if (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    ):
        return False
    return addr.is_global


def validate_domain(domain: Any) -> str | None:
    """Validate and normalize a public domain name; return None if invalid."""
    if not isinstance(domain, str):
        return None
    candidate = domain.strip().rstrip(".").lower()
    if not candidate or len(candidate) > 253:
        return None

    # Reject raw IP literals and blocked local/internal suffixes.
    try:
        ipaddress.ip_address(candidate)
        return None
    except ValueError:
        pass

    if any(candidate == sfx.lstrip(".") or candidate.endswith(sfx) for sfx in _BLOCKED_SUFFIXES):
        return None
    if not _DOMAIN_RE.match(candidate):
        return None
    return candidate


def _run_with_timeout(func, timeout: float):
    """Run func() in a daemon thread and enforce a wall-clock timeout."""
    result: dict[str, Any] = {"value": None, "error": None, "done": False}

    def _target() -> None:
        try:
            result["value"] = func()
        except Exception as exc:
            result["error"] = exc
        finally:
            result["done"] = True

    thread = threading.Thread(target=_target, daemon=True)
    thread.start()
    thread.join(timeout=timeout)
    if not result["done"]:
        raise TimeoutError("Operation timed out.")
    if result["error"] is not None:
        raise result["error"]
    return result["value"]


def resolve_dns(
    domain: str, timeout: float = DNS_TIMEOUT_SECONDS
) -> tuple[list[str] | None, str | None]:
    """Resolve a validated domain to public IPv4/IPv6 addresses and reverse DNS."""
    valid_domain = validate_domain(domain)
    if not valid_domain:
        return None, None

    try:
        addr_info = _run_with_timeout(
            lambda: socket.getaddrinfo(
                valid_domain, None, socket.AF_UNSPEC, socket.SOCK_STREAM
            ),
            timeout,
        )
    except (OSError, TimeoutError):
        return None, None

    public_ips: list[str] = []
    seen: set[str] = set()
    for entry in addr_info or []:
        sockaddr = entry[4] if len(entry) > 4 else ()
        if not sockaddr:
            continue
        raw_ip = str(sockaddr[0]).split("%", 1)[0]
        if raw_ip not in seen and is_public_ip(raw_ip):
            seen.add(raw_ip)
            public_ips.append(raw_ip)
            if len(public_ips) >= MAX_IP_RESULTS:
                break

    if not public_ips:
        return None, None

    reverse_dns: str | None = None
    for ip_addr in public_ips[:3]:
        try:
            host_info = _run_with_timeout(
                lambda target=ip_addr: socket.gethostbyaddr(target),
                timeout,
            )
            if host_info and isinstance(host_info[0], str) and host_info[0].strip():
                reverse_dns = host_info[0].strip().rstrip(".")
                break
        except (OSError, TimeoutError):
            continue

    return public_ips, reverse_dns


def _is_safe_https_url(url: str) -> bool:
    """Ensure an external RDAP/bootstrap URL uses HTTPS and a safe public host."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return False
    if parts.scheme.lower() != "https" or not parts.hostname:
        return False
    host = parts.hostname.strip().rstrip(".").lower()
    if not validate_domain(host):
        return False

    try:
        addr_info = socket.getaddrinfo(host, 443, socket.AF_UNSPEC, socket.SOCK_STREAM)
    except OSError:
        return False

    resolved = [str(entry[4][0]).split("%", 1)[0] for entry in addr_info if len(entry) > 4 and entry[4]]
    return bool(resolved) and all(is_public_ip(ip) for ip in resolved)


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Allow at most MAX_REDIRECTS and block redirects to unsafe/private URLs."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        count = getattr(req, "_clipsecure_redirects", 0)
        if count >= MAX_REDIRECTS:
            raise urllib.error.HTTPError(newurl, code, "Too many redirects.", headers, fp)
        if not _is_safe_https_url(newurl):
            raise urllib.error.URLError("Blocked unsafe redirect target.")
        next_req = super().redirect_request(req, fp, code, msg, headers, newurl)
        if next_req is not None:
            next_req._clipsecure_redirects = count + 1
        return next_req


def _fetch_json(url: str, timeout: float) -> dict[str, Any] | None:
    """Fetch JSON over HTTPS with strict host validation, timeout, and size cap."""
    if not _is_safe_https_url(url):
        return None

    req = urllib.request.Request(
        url,
        headers={
            "Accept": "application/rdap+json, application/json",
            "User-Agent": "ClipSecure/1.0",
        },
        method="GET",
    )
    opener = urllib.request.build_opener(_SafeRedirectHandler)
    try:
        with opener.open(req, timeout=timeout) as resp:
            status = getattr(resp, "status", 200)
            if status < 200 or status >= 300:
                return None
            raw = resp.read(MAX_RDAP_BYTES + 1)
            if len(raw) > MAX_RDAP_BYTES:
                return None
            parsed = json.loads(raw.decode("utf-8"))
            return parsed if isinstance(parsed, dict) else None
    except (OSError, urllib.error.URLError, urllib.error.HTTPError, UnicodeDecodeError, json.JSONDecodeError, TimeoutError):
        return None


def _load_rdap_bootstrap(timeout: float = RDAP_TIMEOUT_SECONDS) -> list[Any] | None:
    """Load and cache IANA RDAP DNS bootstrap service mappings."""
    now = time.monotonic()
    with _bootstrap_lock:
        if (
            _bootstrap_cache["services"] is not None
            and now - _bootstrap_cache["fetched_at"] < BOOTSTRAP_TTL_SECONDS
        ):
            return _bootstrap_cache["services"]

    data = _fetch_json(IANA_RDAP_BOOTSTRAP_URL, timeout=timeout)
    services = data.get("services") if isinstance(data, dict) else None
    if not isinstance(services, list):
        return None

    with _bootstrap_lock:
        _bootstrap_cache["services"] = services
        _bootstrap_cache["fetched_at"] = now
    return services


def find_rdap_base_url(domain: str, timeout: float = RDAP_TIMEOUT_SECONDS) -> str | None:
    """Find the authoritative HTTPS RDAP base URL for domain via IANA bootstrap."""
    services = _load_rdap_bootstrap(timeout=timeout)
    if not services:
        return None

    tld_map: dict[str, str] = {}
    for entry in services:
        if not isinstance(entry, list) or len(entry) != 2:
            continue
        tlds, urls = entry
        if not isinstance(tlds, list) or not isinstance(urls, list):
            continue
        https_urls = [u for u in urls if isinstance(u, str) and u.lower().startswith("https://")]
        if not https_urls:
            continue
        for tld in tlds:
            if isinstance(tld, str) and tld.strip():
                tld_map[tld.strip().lower().lstrip(".")] = https_urls[0]

    labels = domain.split(".")
    for idx in range(1, len(labels)):
        suffix = ".".join(labels[idx:])
        if suffix in tld_map:
            return tld_map[suffix]
    return None


def _extract_registrar_name(entities: Any) -> str | None:
    if not isinstance(entities, list):
        return None
    for entity in entities:
        if not isinstance(entity, dict):
            continue
        roles = entity.get("roles")
        if not isinstance(roles, list) or "registrar" not in roles:
            continue
        vcard = entity.get("vcardArray")
        if isinstance(vcard, list) and len(vcard) >= 2 and isinstance(vcard[1], list):
            for prop in vcard[1]:
                if (
                    isinstance(prop, list)
                    and len(prop) >= 4
                    and prop[0] == "fn"
                    and isinstance(prop[3], str)
                    and prop[3].strip()
                ):
                    return prop[3].strip()
        handle = entity.get("handle")
        if isinstance(handle, str) and handle.strip():
            return handle.strip()
    return None


def parse_rdap_response(data: dict[str, Any], rdap_url: str) -> dict[str, Any] | None:
    """Extract normalized registration_info fields from an RDAP domain payload."""
    if not isinstance(data, dict):
        return None

    info: dict[str, Any] = {}
    domain_name = data.get("ldhName") or data.get("unicodeName")
    if isinstance(domain_name, str) and domain_name.strip():
        info["domain_name"] = domain_name.strip().lower()

    if isinstance(data.get("handle"), str) and data["handle"].strip():
        info["handle"] = data["handle"].strip()

    statuses = data.get("status")
    if isinstance(statuses, list):
        cleaned_statuses = [s.strip() for s in statuses if isinstance(s, str) and s.strip()]
        if cleaned_statuses:
            info["status"] = cleaned_statuses[:10]

    registrar = _extract_registrar_name(data.get("entities"))
    if registrar:
        info["registrar"] = registrar

    events = data.get("events")
    if isinstance(events, list):
        for ev in events:
            if not isinstance(ev, dict):
                continue
            action = ev.get("eventAction")
            date_val = ev.get("eventDate")
            if not isinstance(action, str) or not isinstance(date_val, str) or not date_val.strip():
                continue
            if action == "registration":
                info["created_at"] = date_val.strip()
            elif action == "expiration":
                info["expires_at"] = date_val.strip()
            elif action == "last changed":
                info["updated_at"] = date_val.strip()

    nameservers = data.get("nameservers")
    if isinstance(nameservers, list):
        ns_list = [
            ns["ldhName"].strip().lower()
            for ns in nameservers
            if isinstance(ns, dict) and isinstance(ns.get("ldhName"), str) and ns["ldhName"].strip()
        ]
        if ns_list:
            info["nameservers"] = ns_list[:10]

    if not info:
        return None

    info["rdap_url"] = rdap_url
    return info


def lookup_rdap(domain: str, timeout: float = RDAP_TIMEOUT_SECONDS) -> dict[str, Any] | None:
    """Query the authoritative RDAP service for a validated public domain."""
    valid_domain = validate_domain(domain)
    if not valid_domain:
        return None

    base_url = find_rdap_base_url(valid_domain, timeout=timeout)
    if not base_url:
        return None

    query_url = f"{base_url.rstrip('/')}/domain/{valid_domain}"
    data = _fetch_json(query_url, timeout=timeout)
    if data is None:
        return None
    return parse_rdap_response(data, query_url)


def enrich_domain(domain: str) -> dict[str, Any]:
    """Perform DNS + RDAP enrichment for a domain without raising on external failures."""
    valid_domain = validate_domain(domain)
    if not valid_domain:
        return {
            "ip_addresses": None,
            "reverse_dns": None,
            "registration_info": None,
            "resolved_at": None,
        }

    ip_addresses, reverse_dns = resolve_dns(valid_domain)
    registration_info = lookup_rdap(valid_domain)

    resolved_at = _utc_now_iso() if (ip_addresses or registration_info) else None
    return {
        "ip_addresses": ip_addresses,
        "reverse_dns": reverse_dns,
        "registration_info": registration_info,
        "resolved_at": resolved_at,
    }
