"""Target parsing, scope matching and hard-block rules.

Every target goes through ``parse_target``: scope items when they are saved, and
run targets both when a run is requested and immediately before a tool starts.
Tools are given the parsed ``value``, never the raw input, so what was checked is
exactly what is executed.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import unquote, urlsplit

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

_MAX_LENGTH = 512
_LABEL = r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?"
_HOSTNAME_RE = re.compile(rf"{_LABEL}(?:\.{_LABEL})*")
# A last label like "1" or "0x7f" makes resolvers read the name as an IP address
# ("127.1", "0x7f000001"), and nmap reads "10.0.0-255.1" as a range.
_NUMERIC_LABEL_RE = re.compile(r"(?:[0-9]+|0x[0-9a-f]*)")
_DEFAULT_PORTS = {"http": 80, "https": 443}

# Never allowed, whatever the engagement or instance settings say.
ALWAYS_BLOCKED_CIDRS = [
    "0.0.0.0/8",  # "this host"; Linux routes it to loopback
    "100.64.0.0/10",  # carrier-grade NAT, some cloud metadata
    "127.0.0.0/8",
    "168.63.129.16/32",  # Azure platform endpoint
    "169.254.0.0/16",  # link-local, cloud metadata
    "192.0.0.0/24",  # protocol assignments, Oracle metadata
    "224.0.0.0/4",  # multicast
    "240.0.0.0/4",  # reserved, broadcast
    "::/127",  # unspecified and loopback
    "::ffff:0:0/96",  # IPv4-mapped
    "64:ff9b::/96",  # NAT64
    "2001::/32",  # Teredo
    "2002::/16",  # 6to4
    "fd00:ec2::254/128",  # AWS metadata
    "fe80::/10",
    "ff00::/8",
]

# Allowed only when both the instance and the engagement opt in.
PRIVATE_CIDRS = [
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "fc00::/7",
]

BLOCKED_TLDS = (".gov", ".mil")
BLOCKED_DOMAINS = ("localhost", "metadata.google.internal", "metadata.azure.com")

_ALWAYS_BLOCKED = [ipaddress.ip_network(c) for c in ALWAYS_BLOCKED_CIDRS]
_PRIVATE = [ipaddress.ip_network(c) for c in PRIVATE_CIDRS]


class TargetError(ValueError):
    """The target is malformed or can never be tested."""


@dataclass(frozen=True)
class Target:
    """A validated target. ``network`` is set when the host is an IP or CIDR."""

    kind: str  # ip | cidr | domain | wildcard | url
    value: str
    host: str
    network: IPNetwork | None = None
    port: int | None = None
    path: str = "/"


def _parse_ip(text: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    if "%" in text:  # IPv6 zone IDs only make sense for link-local addresses
        return None
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        return None
    return getattr(addr, "ipv4_mapped", None) or addr


def _parse_host(text: str) -> tuple[str, IPNetwork | None]:
    """Return the canonical host and, for an IP address, its single-host network."""
    host = text
    if not host.isascii():
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError:
            raise TargetError(f"Invalid hostname: {text}") from None
    host = host.lower()

    addr = _parse_ip(host)
    if addr is not None:
        return str(addr), ipaddress.ip_network(addr)

    host = host.removesuffix(".")
    if len(host) > 253 or not _HOSTNAME_RE.fullmatch(host):
        raise TargetError(f"Invalid hostname or IP address: {text}")
    if _NUMERIC_LABEL_RE.fullmatch(host.rsplit(".", 1)[-1]):
        raise TargetError(f"Ambiguous numeric address: {text}. Use a standard IP address.")
    return host, None


def _parse_port(text: str) -> int:
    if not re.fullmatch(r"[0-9]{1,5}", text) or not 1 <= int(text) <= 65535:
        raise TargetError(f"Invalid port: {text}")
    return int(text)


def _host_for_url(host: str) -> str:
    return f"[{host}]" if ":" in host else host


def _parse_url(raw: str) -> Target:
    if "\\" in raw:
        raise TargetError("URLs cannot contain backslashes")
    try:
        parts = urlsplit(raw)
        hostname, port = parts.hostname, parts.port
    except ValueError:
        raise TargetError(f"Invalid URL: {raw}") from None
    if parts.scheme not in _DEFAULT_PORTS:
        raise TargetError("Only http and https URLs are supported")
    if "@" in parts.netloc:
        raise TargetError("URLs cannot contain credentials")
    if not hostname or port == 0:
        raise TargetError(f"Invalid URL: {raw}")

    path = parts.path or "/"
    if any(segment in (".", "..") for segment in unquote(path).split("/")):
        raise TargetError("URL paths cannot contain '.' or '..' segments")

    host, network = _parse_host(hostname)
    default_port = _DEFAULT_PORTS[parts.scheme]
    port = port or default_port
    suffix = "" if port == default_port else f":{port}"
    query = f"?{parts.query}" if parts.query else ""
    return Target(
        kind="url",
        value=f"{parts.scheme}://{_host_for_url(host)}{suffix}{parts.path}{query}",
        host=host,
        network=network,
        port=port,
        path=path,
    )


def parse_target(raw: str) -> Target:
    """Parse a host, host:port, IP, CIDR, URL or ``*.domain`` wildcard."""
    if not isinstance(raw, str):
        raise TargetError("Target must be text")
    raw = raw.strip()
    if not raw:
        raise TargetError("Target cannot be empty")
    if len(raw) > _MAX_LENGTH:
        raise TargetError("Target is too long")
    if raw.startswith("-"):
        raise TargetError("Target cannot start with '-'")
    if any(c.isspace() or not c.isprintable() for c in raw):
        raise TargetError("Target cannot contain spaces or control characters")

    if "://" in raw:
        return _parse_url(raw)

    if raw.startswith("*."):
        host, network = _parse_host(raw[2:])
        if network is not None:
            raise TargetError("Wildcards apply to domains, not IP addresses")
        return Target(kind="wildcard", value=f"*.{host}", host=host)

    if "/" in raw:
        try:
            network = ipaddress.ip_network(raw, strict=False)
        except ValueError:
            raise TargetError(
                f"Invalid CIDR: {raw}. To test a web path, use a full http(s) URL."
            ) from None
        if network.num_addresses == 1:
            host, network = _parse_host(str(network.network_address))
            return Target(kind="ip", value=host, host=host, network=network)
        return Target(kind="cidr", value=str(network), host=str(network), network=network)

    host_text, port = raw, None
    bracketed = re.fullmatch(r"\[([^\]]+)\](?::(.*))?", raw)
    if bracketed:
        host_text = bracketed.group(1)
        port = _parse_port(bracketed.group(2)) if bracketed.group(2) is not None else None
    elif raw.count(":") == 1:
        host_text, port_text = raw.split(":")
        port = _parse_port(port_text)

    host, network = _parse_host(host_text)
    return Target(
        kind="domain" if network is None else "ip",
        value=host if port is None else f"{_host_for_url(host)}:{port}",
        host=host,
        network=network,
        port=port,
    )


def parse_scope_item(raw: str) -> Target:
    """Parse a scope item. A URL may end in ``/*``, which means the same as ``/``."""
    if isinstance(raw, str) and "://" in raw:
        raw = raw.strip()
        if raw.endswith("/*"):
            raw = raw[:-1]
        if "*" in raw:
            raise TargetError("URLs can only use '*' at the end of the path")
    return parse_target(raw)


# ── Hard blocks ───────────────────────────────────────────────────────────────


def check_network(network: IPNetwork, allow_private: bool = False) -> None:
    """Raise TargetError if any address in ``network`` must never be tested."""
    for blocked in _ALWAYS_BLOCKED:
        if network.version == blocked.version and network.overlaps(blocked):
            raise TargetError(f"{network} overlaps the blocked range {blocked}")
    for private in _PRIVATE:
        if network.version != private.version or not network.overlaps(private):
            continue
        if not (allow_private and network.subnet_of(private)):
            raise TargetError(f"{network} overlaps the private range {private}")


def check_hard_blocks(target: Target, allow_private: bool = False) -> None:
    """Raise TargetError if the target must never be tested, whatever the scope."""
    if target.network is not None:
        check_network(target.network, allow_private)
        return
    for tld in BLOCKED_TLDS:
        if target.host.endswith(tld) or target.host == tld[1:]:
            raise TargetError(f"{target.host} uses the blocked TLD {tld}")
    for domain in BLOCKED_DOMAINS:
        if _is_same_or_subdomain(target.host, domain):
            raise TargetError(f"{target.host} matches the blocked domain {domain}")


# ── Scope matching ────────────────────────────────────────────────────────────


def _is_same_or_subdomain(host: str, parent: str) -> bool:
    return host == parent or host.endswith(f".{parent}")


def _path_contains(parent: str, child: str) -> bool:
    parent = unquote(parent).rstrip("/")
    child = unquote(child)
    return child == parent or child.startswith(f"{parent}/")


def scope_covers(scope: Target, target: Target) -> bool:
    """True if ``target`` lies entirely inside the scope item.

    A URL scope item authorises only that URL and what is below it. Testing the
    whole host needs a domain or IP scope item. A wildcard authorises the subdomains,
    but not the domain itself.
    """
    if scope.kind == "url":
        return (
            target.kind == "url"
            and target.host == scope.host
            and target.port == scope.port
            and _path_contains(scope.path, target.path)
        )
    if scope.network is not None:
        return (
            target.network is not None
            and target.network.version == scope.network.version
            and target.network.subnet_of(scope.network)
        )
    if target.network is not None:
        return False
    if scope.kind == "wildcard" and target.kind != "wildcard":
        return target.host.endswith(f".{scope.host}")
    return _is_same_or_subdomain(target.host, scope.host)


def scope_overlaps(excluded: Target, target: Target) -> bool:
    """True if testing ``target`` could touch the excluded item.

    Unlike in ``scope_covers``, a wildcard includes the domain itself here.
    """
    if excluded.network is not None:
        if (
            target.network is None
            or target.network.version != excluded.network.version
            or not target.network.overlaps(excluded.network)
        ):
            return False
    elif target.network is not None:
        return False
    elif excluded.kind == "url":
        if target.host != excluded.host:
            return False
    elif not _is_same_or_subdomain(target.host, excluded.host):
        return False

    if excluded.kind == "url" and target.kind == "url":
        return target.port == excluded.port and (
            _path_contains(excluded.path, target.path) or _path_contains(target.path, excluded.path)
        )
    return True
