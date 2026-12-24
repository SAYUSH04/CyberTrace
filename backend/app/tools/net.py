"""Small helpers for addresses found in real logs."""

import ipaddress


def clean_ip(value: str | None) -> str | None:
    """A usable remote address, or None. "::ffff:1.2.3.4" is 1.2.3.4; loopback and "-" mean "this computer"."""
    try:
        ip = ipaddress.ip_address(str(value or "").strip().split("%")[0])
    except ValueError:
        return None
    ip = getattr(ip, "ipv4_mapped", None) or ip
    return None if ip.is_loopback or ip.is_unspecified else str(ip)
