"""target_guard.py -- "is this target safe to connect to from a
public-facing server" check, shared by every cli_scripts/*.py tool that
makes an outbound connection to a user-supplied host/IP.

Only active when the PUBLIC_TARGETS_ONLY environment variable is set to a
truthy value. That's how the public-facing deployment
(networktools.fireit.cz, on lima) opts in; the LAN-only deployment
(juliet:5000) and any direct CLI use (SSH, a technician debugging
something internal) stay fully unrestricted, since subprocess.run()
without an explicit env= override inherits the parent process's
environment -- webui/app.py doesn't need to pass this down explicitly,
PUBLIC_TARGETS_ONLY set on the container reaches every tool it launches
for free.

Not a general-purpose SSRF library -- just enough for this toolbox's own
tools: reject any target (a literal IP, or every A/AAAA record a hostname
resolves to) that isn't a globally-routable public address, and hand back
one pinned IP to actually connect to, so a second, independent DNS
resolution at connect time -- what a DNS-rebinding attack depends on --
can't point somewhere other than what was just validated.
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
    """Networks to block beyond the standard non-public ranges -- mainly
    this deployment's own public IP(s), to close the "redirect/resolve
    back to yourself" hairpin case (an attacker pointing a hostname at the
    house's own public IP, which NATs right back into the LAN). Comma-
    separated IPs or CIDRs in BLOCKED_TARGET_IPS, e.g.
    "203.0.113.5,203.0.113.8/29".
    """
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
    """True if ip_str is a globally-routable public address.

    Rejects private (RFC1918) / unique-local (ULA) addresses, loopback,
    link-local, CGNAT (100.64.0.0/10 -- ipaddress doesn't flag this as
    private on its own), multicast, reserved/documentation ranges,
    unspecified, an IPv4-mapped IPv6 address whose embedded IPv4 is itself
    non-public, and anything listed in BLOCKED_TARGET_IPS.
    """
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
    """Validate `host` (an IP literal or a hostname) and return the single
    IP address to actually connect to.

    For a hostname: resolves every A/AAAA record via getaddrinfo and
    requires ALL of them to be public -- a hostname with even one internal
    record is treated as unsafe, since round-robin/weighted DNS could
    otherwise hand this check a safe record while a real client (or a
    second lookup moments later) gets an internal one. The first resolved
    address is returned as the pin: the caller connects to that IP literal
    directly instead of letting the underlying connect call re-resolve the
    hostname a second time, which is what DNS rebinding depends on.

    Raises TargetBlockedError if the target can't be resolved at all, or
    isn't public.
    """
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


class pinned_connection:
    """Context manager: while active, any socket.create_connection((host,
    port), ...) call anywhere in this process -- not just ones this module
    makes directly -- is redirected to connect to `pinned_ip` instead, for
    that exact `host` value. Lets a caller keep passing the original
    hostname everywhere it's needed for something else (TLS SNI, an HTTP
    Host header) while guaranteeing the actual TCP connection goes to the
    one address that was just validated, with no second DNS lookup.

    A process-wide monkeypatch, deliberately not thread-safe for several
    different targets at once -- fine here because every cli_scripts tool
    that uses this processes one target at a time in a sequential loop,
    never from multiple threads. UDP-based protocol tests (raw
    socket.socket().sendto(), not create_connection) aren't covered by
    this -- callers using those should substitute the pinned IP directly
    instead, see protocol_tester.py's UDP_PROTOCOLS handling.
    """

    def __init__(self, host, pinned_ip):
        self._host = host
        self._pinned_ip = pinned_ip
        self._real = None

    def __enter__(self):
        self._real = socket.create_connection

        def patched(address, *args, **kwargs):
            host, port = address
            if host == self._host:
                address = (self._pinned_ip, port)
            return self._real(address, *args, **kwargs)

        socket.create_connection = patched
        return self

    def __exit__(self, *exc_info):
        socket.create_connection = self._real
        return False
