"""cert_tools.target_guard -- "is this target safe to connect to from a
public-facing server" check for fetch_chain_from_host's live host check.

Deliberate duplicate of cli_scripts/target_guard.py rather than a shared
import -- this app is its own installable package (see this app's
web/app.py docstring: "no shared code between [parser.py and keys.py]"),
and cli_scripts/ is a separate, non-installed directory only reachable via
the dev-server's own sys.path trick. ~60 lines, simple enough that keeping
two small copies in sync beats fighting that package boundary.

Only active when the PUBLIC_TARGETS_ONLY environment variable is set to a
truthy value -- set on the public-facing deployment (networktools.fireit.cz,
on lima) only; the LAN-only deployment (juliet:5000) stays unrestricted.
"""
import ipaddress
import os
import socket

ENV_VAR = "PUBLIC_TARGETS_ONLY"
EXTRA_BLOCKED_ENV_VAR = "BLOCKED_TARGET_IPS"


class TargetBlockedError(Exception):
    """Raised when a target isn't allowed while PUBLIC_TARGETS_ONLY is set."""


def public_targets_required():
    return os.environ.get(ENV_VAR, "").strip().lower() in ("1", "true", "yes", "on")


def _extra_blocked_networks():
    raw = os.environ.get(EXTRA_BLOCKED_ENV_VAR, "")
    nets = []
    for item in raw.split(","):
        item = item.strip()
        if not item:
            continue
        try:
            nets.append(ipaddress.ip_network(item, strict=False))
        except ValueError:
            continue
    return nets


def is_public_ip(ip_str):
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False

    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped

    if (ip.is_private or ip.is_loopback or ip.is_link_local or
            ip.is_multicast or ip.is_reserved or ip.is_unspecified):
        return False
    if ip.version == 4 and ip in ipaddress.ip_network("100.64.0.0/10"):
        return False

    return not any(ip in net for net in _extra_blocked_networks())


def resolve_and_pin(host, port=0):
    """Validate `host` and return the single IP to actually connect to --
    see cli_scripts/target_guard.py's docstring for the full rationale
    (all A/AAAA records must be public, first one returned is the pin)."""
    try:
        ipaddress.ip_address(host)
        is_literal = True
    except ValueError:
        is_literal = False

    if is_literal:
        if not is_public_ip(host):
            raise TargetBlockedError(f"'{host}' is not a public address -- blocked")
        return host

    try:
        infos = socket.getaddrinfo(host, port or None, proto=socket.IPPROTO_TCP)
    except socket.gaierror as e:
        raise TargetBlockedError(f"could not resolve '{host}': {e}")

    ips = list(dict.fromkeys(info[4][0] for info in infos))
    if not ips:
        raise TargetBlockedError(f"'{host}' did not resolve to any address")
    for ip in ips:
        if not is_public_ip(ip):
            raise TargetBlockedError(
                f"'{host}' resolves to a non-public address ({ip}) -- blocked")
    return ips[0]
