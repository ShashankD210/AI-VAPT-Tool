"""Authentication and explicit target-scope helpers for the HTTP API.

The allowlist is intentionally exact-match: wildcard and suffix matching are
not supported. Configure hostnames/IPs/bucket identifiers that are authorized.
"""
from __future__ import annotations

import hmac
import ipaddress
import re
from collections.abc import Iterable
from urllib.parse import urlsplit


def authorization_matches(header: str | None, expected_token: str) -> bool:
    """Return True only for an exact Bearer token match."""
    if not header or not expected_token:
        return False
    scheme, separator, supplied = header.strip().partition(" ")
    return bool(
        separator
        and scheme.lower() == "bearer"
        and supplied.strip()
        and hmac.compare_digest(supplied.strip(), expected_token)
    )


def _hostname(value: str, allowed_schemes: tuple[str, ...]) -> str:
    parsed = urlsplit(value)
    if (
        parsed.scheme.lower() not in allowed_schemes
        or not parsed.hostname
        or not parsed.netloc
    ):
        raise ValueError("A valid URL with an allowed scheme is required")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("Credentials in target URLs are not allowed")
    try:
        _ = parsed.port  # Force validation of malformed/out-of-range ports.
    except ValueError as exc:
        raise ValueError("Target URL contains an invalid port") from exc
    hostname = parsed.hostname.rstrip(".")
    if not hostname or any(char.isspace() for char in hostname):
        raise ValueError("Target URL contains an invalid hostname")
    return hostname.encode("idna").decode("ascii").lower()


def target_identifier(target: str, scan_type: str) -> str:
    """Extract the exact allowlist identity for a supported scan target."""
    if not isinstance(target, str) or not target.strip() or len(target) > 2048:
        raise ValueError("Target must be a non-empty string of at most 2048 characters")
    value = target.strip()
    if scan_type in {"web", "api"}:
        return _hostname(value, ("http", "https"))
    if scan_type == "network":
        return ipaddress.ip_address(value).compressed.lower()
    if scan_type == "cloud":
        if value.lower().startswith("s3://"):
            parsed = urlsplit(value)
            if (
                not parsed.netloc
                or parsed.username
                or parsed.password
                or any(c in parsed.netloc for c in "/\\")
            ):
                raise ValueError("A valid s3://bucket target is required")
            return parsed.netloc.lower()
        if value.lower().startswith(("http://", "https://")):
            return _hostname(value, ("http", "https"))
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,252}", value):
            raise ValueError("Cloud target must be a bucket identifier or HTTP(S) URL")
        return value.lower()
    raise ValueError("Unsupported scan type")


def configured_scan_targets(
    configured_targets: Iterable[str], environment_value: str | None = None
) -> list[str]:
    """Resolve the exact allowlist, with a non-empty environment override."""
    if environment_value and environment_value.strip():
        return [item.strip() for item in environment_value.split(",") if item.strip()]
    if isinstance(configured_targets, str):
        return [item.strip() for item in configured_targets.split(",") if item.strip()]
    return [
        str(item).strip()
        for item in (configured_targets or [])
        if str(item).strip()
    ]


def is_target_allowed(
    target: str, scan_type: str, allowed_targets: Iterable[str]
) -> bool:
    """Check a target against a configured exact-match allowlist."""
    try:
        identity = target_identifier(target, scan_type)
    except (TypeError, ValueError):
        return False
    entries = (
        allowed_targets.split(",")
        if isinstance(allowed_targets, str)
        else (allowed_targets or [])
    )
    normalized = {
        str(entry).strip().rstrip(".").lower()
        for entry in entries
        if str(entry).strip()
    }
    return identity in normalized
