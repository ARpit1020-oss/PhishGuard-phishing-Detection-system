"""URL validation, normalisation and SSRF guards."""
from __future__ import annotations

import ipaddress
import math
import re
import socket
from dataclasses import dataclass, asdict
from urllib.parse import urlsplit, quote

from .brands import MULTI_SUFFIXES

MAX_URL_LEN = 2048
_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
_NUMERIC_HOST = re.compile(r"^(0x[0-9a-f]+|\d+)(\.(0x[0-9a-f]+|\d+)){0,3}$", re.I)
_SAFE = "/%:@!$&'()*+,;=-._~"


class URLValidationError(ValueError):
    """Raised with a user-presentable message."""


class BlockedTargetError(Exception):
    """Raised when a target resolves to a non-public address (SSRF protection)."""


@dataclass
class ParsedURL:
    raw: str
    url: str
    scheme: str
    host: str
    port: int | None
    path: str
    query: str
    fragment: str
    userinfo: str
    is_ip: bool
    ip_obfuscated: bool
    registered_domain: str
    subdomain: str
    suffix: str
    scheme_assumed: bool
    unicode_host: str

    @property
    def effective_port(self) -> int:
        return self.port or (443 if self.scheme == "https" else 80)

    def as_dict(self) -> dict:
        return asdict(self)


def split_domain(host: str) -> tuple:
    labels = host.split(".")
    if len(labels) < 2:
        return host, "", ""
    last2 = ".".join(labels[-2:])
    if last2 in MULTI_SUFFIXES and len(labels) >= 3:
        return ".".join(labels[-3:]), ".".join(labels[:-3]), last2
    return last2, ".".join(labels[:-2]), labels[-1]


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = {}
    for c in s:
        counts[c] = counts.get(c, 0) + 1
    n = len(s)
    return -sum((v / n) * math.log2(v / n) for v in counts.values())


def parse_url(raw: str) -> ParsedURL:
    if raw is None or not str(raw).strip():
        raise URLValidationError("Please enter a URL to scan.")
    s = str(raw).strip()
    if len(s) > MAX_URL_LEN:
        raise URLValidationError(f"URL is too long (maximum {MAX_URL_LEN} characters).")
    if re.search(r"[\s\x00-\x1f\x7f]", s):
        raise URLValidationError("URL must not contain spaces or control characters.")

    assumed = False
    if "://" in s:
        scheme = s.split("://", 1)[0].lower()
        if scheme not in ("http", "https"):
            raise URLValidationError("Only http:// and https:// URLs can be scanned.")
    elif re.match(r"^[a-zA-Z][a-zA-Z0-9+.\-]*:(?!\d+(/|$|\?|#))", s):
        raise URLValidationError("Only http:// and https:// URLs can be scanned.")
    else:
        s, assumed = "https://" + s, True

    try:
        parts = urlsplit(s)
        port = parts.port
        host = parts.hostname
    except ValueError:
        raise URLValidationError("The URL is malformed (invalid host or port).")
    if not host:
        raise URLValidationError("The URL does not contain a host name.")
    host = host.rstrip(".").lower()
    userinfo = parts.netloc.rpartition("@")[0] if "@" in parts.netloc else ""

    is_ip = obfuscated = False
    if ":" in host:
        try:
            host = str(ipaddress.IPv6Address(host))
            is_ip = True
        except ValueError:
            raise URLValidationError("Invalid IPv6 address in URL.")
    else:
        try:
            ipaddress.IPv4Address(host)
            is_ip = True
        except ValueError:
            if _NUMERIC_HOST.match(host):
                try:
                    host = socket.inet_ntoa(socket.inet_aton(host))
                    is_ip = obfuscated = True
                except OSError:
                    raise URLValidationError("Invalid numeric host in URL.")
    unicode_host = host
    if not is_ip:
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError:
            raise URLValidationError("The domain name contains invalid characters.")
        host = host.lower()
        labels = host.split(".")
        if len(host) > 253 or any(not _LABEL.match(l) for l in labels):
            raise URLValidationError("The domain name is not valid.")
        if len(labels) < 2:
            raise URLValidationError("Please enter a fully-qualified domain name (e.g. example.com).")
        if labels[-1].isdigit():
            raise URLValidationError("The top-level domain cannot be numeric.")
        try:
            unicode_host = host.encode("ascii").decode("idna")
        except UnicodeError:
            unicode_host = host

    reg, sub, suffix = (host, "", "") if is_ip else split_domain(host)
    path = quote(parts.path, safe=_SAFE)
    query = quote(parts.query, safe=_SAFE + "?")
    fragment = quote(parts.fragment, safe=_SAFE + "?")
    netloc_host = f"[{host}]" if ":" in host else host
    netloc = (userinfo + "@" if userinfo else "") + netloc_host + (f":{port}" if port else "")
    url = f"{parts.scheme.lower()}://{netloc}{path or '/'}" + (f"?{query}" if query else "") + (f"#{fragment}" if fragment else "")
    return ParsedURL(
        raw=str(raw).strip(), url=url, scheme=parts.scheme.lower(), host=host, port=port, path=path or "/",
        query=query, fragment=fragment, userinfo=userinfo, is_ip=is_ip, ip_obfuscated=obfuscated,
        registered_domain=reg, subdomain=sub, suffix=suffix, scheme_assumed=assumed, unicode_host=unicode_host,
    )


def is_public_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    return addr.is_global and not addr.is_multicast


def ip_classification(ip: str) -> str:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return "invalid"
    for name in ("is_loopback", "is_private", "is_link_local", "is_multicast", "is_reserved", "is_unspecified"):
        if getattr(a, name, False):
            return name[3:].replace("_", " ")
    return "public" if a.is_global else "non-global"


def ensure_public(ips: list, allow_private: bool = False) -> None:
    if allow_private:
        return
    bad = [ip for ip in ips if not is_public_ip(ip)]
    if bad or not ips:
        raise BlockedTargetError("Target resolves to a non-public address: " + ", ".join(bad or ["(none)"]))
