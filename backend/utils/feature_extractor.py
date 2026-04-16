import ipaddress
import re
from urllib.parse import urlparse


def _normalize_url(url: str) -> str:
    if not re.match(r"^https?://", url, flags=re.IGNORECASE):
        return "http://" + url
    return url


def _has_ip(hostname: str) -> int:
    if not hostname:
        return 0
    try:
        ipaddress.ip_address(hostname)
        return 1
    except ValueError:
        return 0


def _subdomain_count(hostname: str) -> int:
    if not hostname:
        return 0
    parts = hostname.split(".")
    if len(parts) <= 2:
        return 0
    return len(parts) - 2


def _mock_domain_age_days(hostname: str) -> int:
    # Mock strategy: stable deterministic value without external API call.
    if not hostname:
        return 0
    return (sum(ord(ch) for ch in hostname) % 3650) + 30


def validate_url_input(url: str) -> tuple[bool, str]:
    raw = (url or "").strip()
    if not raw:
        return False, "URL is required."

    if " " in raw:
        return False, "URL must not contain spaces."

    normalized = _normalize_url(raw)
    parsed = urlparse(normalized)
    hostname = parsed.hostname or ""

    if not hostname:
        # Fallback if URL parsing failed completely
        hostname = raw

    return True, ""


def extract_url_features(url: str) -> dict:
    try:
        normalized = _normalize_url(url.strip())
        parsed = urlparse(normalized)
        hostname = parsed.hostname or ""

        special_chars = re.findall(r"[^a-zA-Z0-9]", normalized)
        return {
            "url_length": len(normalized),
            "special_char_count": len(special_chars),
            "has_ip_address": _has_ip(hostname),
            "uses_https": 1 if parsed.scheme.lower() == "https" else 0,
            "subdomain_count": _subdomain_count(hostname),
            "domain_age_days": _mock_domain_age_days(hostname),
        }
    except Exception:
        # Fallback for heavily malformed strings that crash urllib
        return {
            "url_length": len(url),
            "special_char_count": len(re.findall(r"[^a-zA-Z0-9]", url)),
            "has_ip_address": 0,
            "uses_https": 0,
            "subdomain_count": 0,
            "domain_age_days": 1,
        }
