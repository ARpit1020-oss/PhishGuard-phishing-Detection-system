"""Network collectors. Every function returns a dict with a `status` and never raises.

Status vocabulary (so "failed to check" is never confused with "checked and fine"):
  ok / valid / invalid / nxdomain / not_found / blocked / not_applicable / skipped / unavailable
"""
from __future__ import annotations

import re
import socket
import ssl
import threading
import warnings
from datetime import datetime, timezone

import requests
from dateutil import parser as dtparser

from .urltools import (ParsedURL, parse_url, URLValidationError, BlockedTargetError, ensure_public,
                       ip_classification, is_public_ip)
from .content import analyze_html

warnings.filterwarnings("ignore", message="Unverified HTTPS request")
NXDOMAIN_CODES = {c for c in (getattr(socket, "EAI_NONAME", None), getattr(socket, "EAI_NODATA", None), 11001, 11004) if c is not None}


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def run_with_timeout(fn, timeout, *args):
    box = {}

    def target():
        try:
            box["v"] = fn(*args)
        except BaseException as exc:  # noqa: BLE001 - re-raised in caller thread
            box["e"] = exc

    t = threading.Thread(target=target, daemon=True)
    t.start()
    t.join(timeout)
    if t.is_alive():
        raise TimeoutError("operation timed out")
    if "e" in box:
        raise box["e"]
    return box.get("v")


# --------------------------------------------------------------------------- DNS
def dns_lookup(parsed: ParsedURL, settings) -> dict:
    res = {"status": "ok", "addresses": [], "ipv4": [], "ipv6": [], "canonical_name": None, "aliases": [],
           "reverse_dns": None, "blocked_addresses": [], "error": None, "ip_info": []}
    if parsed.is_ip:
        res["addresses"] = [parsed.host]
        res["note"] = "Host is a literal IP address - no DNS lookup was necessary."
    else:
        try:
            infos = run_with_timeout(lambda: socket.getaddrinfo(parsed.host, None, type=socket.SOCK_STREAM), settings.dns_timeout)
            res["addresses"] = sorted({i[4][0] for i in infos})
            try:
                canon, aliases, _ = run_with_timeout(socket.gethostbyname_ex, 3, parsed.host)
                res["canonical_name"], res["aliases"] = canon, aliases
            except Exception:  # noqa: BLE001 - canonical name is optional
                pass
        except TimeoutError:
            return {**res, "status": "unavailable", "error": "DNS lookup timed out."}
        except socket.gaierror as exc:
            if exc.errno in NXDOMAIN_CODES:
                return {**res, "status": "nxdomain", "error": "The domain name does not resolve (no DNS record found)."}
            return {**res, "status": "unavailable", "error": f"DNS resolver error: {exc.strerror or exc}"}
        except OSError as exc:
            return {**res, "status": "unavailable", "error": f"DNS error: {exc}"}
    res["ipv4"] = [a for a in res["addresses"] if ":" not in a]
    res["ipv6"] = [a for a in res["addresses"] if ":" in a]
    res["blocked_addresses"] = [a for a in res["addresses"] if not is_public_ip(a)]
    for a in res["addresses"][:6]:
        res["ip_info"].append({"ip": a, "version": 6 if ":" in a else 4, "class": ip_classification(a)})
    if res["blocked_addresses"] and not settings.allow_private_targets:
        res["status"] = "blocked"
        res["error"] = "Host resolves to a private/reserved address; content fetching was blocked (SSRF protection)."
        return res
    try:
        res["reverse_dns"] = run_with_timeout(lambda: socket.gethostbyaddr(res["addresses"][0])[0], 3)
    except Exception:  # noqa: BLE001 - PTR records are frequently absent
        res["reverse_dns"] = None
    return res


# --------------------------------------------------------------------------- TLS
def ssl_check(parsed: ParsedURL, dns: dict, settings) -> dict:
    res = {"status": "not_applicable", "error": None}
    if parsed.scheme != "https":
        res["note"] = "URL uses plain HTTP, so no TLS certificate is presented."
        return res
    ips = dns.get("addresses") or []
    if not ips:
        return {"status": "unavailable", "error": "No IP address available to connect to."}
    try:
        ensure_public(ips, settings.allow_private_targets)
    except BlockedTargetError as exc:
        return {"status": "blocked", "error": str(exc)}
    host, port = parsed.host, parsed.effective_port
    ctx = ssl.create_default_context()
    sock = None
    try:
        sock = socket.create_connection((ips[0], port), timeout=settings.connect_timeout)
        tls = ctx.wrap_socket(sock, server_hostname=host)   # IP literals are matched against IP SANs
        cert = tls.getpeercert()
        res.update(_parse_cert(cert))
        res.update(status="valid", tls_version=tls.version(), cipher=(tls.cipher() or [None])[0], hostname_match=True,
                   connected_ip=ips[0], port=port)
        tls.close()
        return res
    except ssl.SSLCertVerificationError as exc:
        return {"status": "invalid", "error": exc.verify_message or str(exc), "verify_code": exc.verify_code,
                "hostname_match": _cert_reason(exc) != "hostname_mismatch",
                "reason": _cert_reason(exc), "connected_ip": ips[0], "port": port}
    except ssl.SSLError as exc:
        return {"status": "invalid", "error": f"TLS handshake failed: {exc.reason or exc}", "reason": "handshake_failed",
                "connected_ip": ips[0], "port": port}
    except ConnectionRefusedError:
        return {"status": "no_tls", "error": f"Connection refused on port {port}; server does not accept HTTPS here.", "port": port}
    except (socket.timeout, TimeoutError):
        return {"status": "unavailable", "error": "Connection to port %d timed out." % port, "port": port}
    except (OSError, ValueError) as exc:
        return {"status": "unavailable", "error": f"Network error while connecting: {exc}", "port": port}
    finally:
        try:
            if sock:
                sock.close()
        except OSError:
            pass


def _cert_reason(exc: ssl.SSLCertVerificationError) -> str:
    msg = (exc.verify_message or "").lower()
    if "expired" in msg:
        return "expired"
    if "self-signed" in msg or "self signed" in msg:
        return "self_signed"
    if "hostname" in msg or "doesn't match" in msg or "does not match" in msg:
        return "hostname_mismatch"
    if "unable to get local issuer" in msg or "unable to verify" in msg:
        return "untrusted_issuer"
    return "verification_failed"


def _flat(rdn) -> dict:
    return {k: v for part in (rdn or ()) for k, v in part}


def _parse_cert(cert: dict) -> dict:
    subj, issuer = _flat(cert.get("subject")), _flat(cert.get("issuer"))
    out = {"subject_cn": subj.get("commonName"), "issuer_cn": issuer.get("commonName"),
           "issuer_org": issuer.get("organizationName"), "serial": cert.get("serialNumber"),
           "san": [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"][:25]}
    try:
        nb = datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notBefore"]), timezone.utc)
        na = datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), timezone.utc)
        out.update(not_before=nb.isoformat(), not_after=na.isoformat(),
                   days_remaining=(na - datetime.now(timezone.utc)).days,
                   age_days=(datetime.now(timezone.utc) - nb).days)
    except (KeyError, ValueError):
        pass
    return out


# --------------------------------------------------------------------------- Registration (RDAP / WHOIS)
def _to_utc(value: str):
    dt = dtparser.parse(value)
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def _age(created):
    return max(0, (datetime.now(timezone.utc) - created).days) if created else None


def rdap_lookup(domain: str, settings) -> dict:
    try:
        r = requests.get(f"https://rdap.org/domain/{domain}", timeout=(settings.connect_timeout, settings.read_timeout),
                         headers={"Accept": "application/rdap+json", "User-Agent": settings.user_agent}, allow_redirects=True)
    except requests.RequestException as exc:
        return {"status": "unavailable", "source": "RDAP", "error": f"RDAP request failed: {type(exc).__name__}"}
    if r.status_code == 404:
        return {"status": "not_found", "source": "RDAP", "error": "RDAP reports no registration record for this domain."}
    if r.status_code != 200:
        return {"status": "unavailable", "source": "RDAP", "error": f"RDAP service returned HTTP {r.status_code}."}
    try:
        data = r.json()
    except ValueError:
        return {"status": "unavailable", "source": "RDAP", "error": "RDAP returned an unreadable response."}
    events = {e.get("eventAction"): e.get("eventDate") for e in data.get("events", []) if isinstance(e, dict)}
    registrar = None
    for ent in data.get("entities", []):
        if "registrar" in (ent.get("roles") or []):
            for item in (ent.get("vcardArray") or [None, []])[1]:
                if item and item[0] == "fn":
                    registrar = item[3]
    created = _to_utc(events["registration"]) if events.get("registration") else None
    return {"status": "ok" if created else "partial", "source": "RDAP", "created": created.isoformat() if created else None,
            "updated": events.get("last changed"), "expires": events.get("expiration"), "age_days": _age(created),
            "registrar": registrar, "nameservers": [n.get("ldhName") for n in data.get("nameservers", [])][:8],
            "domain_status": data.get("status", [])[:8], "error": None}


_WHOIS_DATE = re.compile(r"^\s*(creation date|created on|created|registered on|registration time|domain registration date|registered)\s*:\s*(.+)$", re.I | re.M)


def parse_whois_text(text: str) -> dict:
    m = _WHOIS_DATE.search(text)
    registrar = re.search(r"^\s*registrar\s*:\s*(.+)$", text, re.I | re.M)
    created = None
    if m:
        try:
            created = _to_utc(m.group(2).strip())
        except (ValueError, OverflowError):
            created = None
    return {"created": created.isoformat() if created else None, "age_days": _age(created),
            "registrar": registrar.group(1).strip() if registrar else None}


def _whois_query(server: str, query: str, timeout: float) -> str:
    if not re.fullmatch(r"[a-z0-9.\-]+", server):
        raise ValueError("bad whois server")
    with socket.create_connection((server, 43), timeout=timeout) as s:
        s.settimeout(timeout)
        s.sendall((query + "\r\n").encode())
        chunks, total = [], 0
        while total < 100_000:
            b = s.recv(4096)
            if not b:
                break
            chunks.append(b)
            total += len(b)
    return b"".join(chunks).decode("utf-8", "replace")


def whois_lookup(domain: str, settings) -> dict:
    try:
        tld = domain.rsplit(".", 1)[-1]
        iana = _whois_query("whois.iana.org", tld, settings.connect_timeout)
        ref = re.search(r"^\s*(?:refer|whois)\s*:\s*(\S+)", iana, re.I | re.M)
        if not ref:
            return {"status": "unavailable", "source": "WHOIS", "error": "No WHOIS server known for this TLD."}
        info = parse_whois_text(_whois_query(ref.group(1).lower(), domain, settings.connect_timeout))
        info.update(source="WHOIS", status="ok" if info["created"] else "partial", error=None if info["created"] else "WHOIS response had no creation date.")
        return info
    except (OSError, ValueError, TimeoutError) as exc:
        return {"status": "unavailable", "source": "WHOIS", "error": f"WHOIS query failed: {type(exc).__name__}"}


def registration_lookup(parsed: ParsedURL, settings) -> dict:
    if parsed.is_ip:
        return {"status": "not_applicable", "error": None, "note": "Host is an IP address; domain registration data does not apply."}
    res = rdap_lookup(parsed.registered_domain, settings)
    if res["status"] == "unavailable":
        fallback = whois_lookup(parsed.registered_domain, settings)
        if fallback["status"] in ("ok", "partial"):
            return fallback
        res["error"] = f"{res['error']} Fallback: {fallback['error']}"
    return res


# --------------------------------------------------------------------------- HTTP: redirect chain + page content
def fetch_chain(parsed: ParsedURL, dns: dict, settings) -> dict:
    """Follow redirects manually, re-validating EVERY hop against the SSRF policy. Never runs scripts."""
    res = {"status": "ok", "hops": [], "final_url": None, "final_status": None, "tls_verification_failed": False,
           "error": None, "content": None, "downgraded_to_http": False, "tried_http_fallback": False}
    sess = requests.Session()
    sess.headers.update({"User-Agent": settings.user_agent, "Accept": "text/html,*/*;q=0.5"})
    url, seen = parsed.url, set()
    for n in range(settings.max_redirects + 1):
        if url in seen:
            res.update(status="loop", error="Redirect loop detected.")
            return res
        seen.add(url)
        try:
            hop_p = parse_url(url)
            ips = dns["addresses"] if n == 0 and dns.get("addresses") else _resolve(hop_p, settings)
            ensure_public(ips, settings.allow_private_targets)
        except (URLValidationError, BlockedTargetError) as exc:
            res["hops"].append({"n": n, "url": url, "status_code": None, "note": f"Blocked: {exc}"})
            res.update(status="blocked", error=f"Redirect target rejected by safety policy: {exc}")
            return res
        except OSError as exc:
            res.update(status="unavailable", error=f"Could not resolve redirect target: {exc}")
            return res
        t0 = datetime.now(timezone.utc)
        resp = None
        for verify in (True, False):
            try:
                resp = sess.get(url, allow_redirects=False, stream=True, verify=verify,
                                timeout=(settings.connect_timeout, settings.read_timeout))
                res["tls_verification_failed"] |= not verify
                break
            except requests.exceptions.SSLError:
                if not verify:
                    break
                continue
            except requests.RequestException as exc:
                if n == 0 and parsed.scheme_assumed and url.startswith("https://") and not res["tried_http_fallback"]:
                    res["tried_http_fallback"] = True
                    url = "http://" + url[len("https://"):]
                    seen.discard(url)
                    resp = "retry"
                    break
                res.update(status="unavailable", error=f"Site could not be reached ({type(exc).__name__}).")
                return res
        if resp == "retry":
            continue
        if resp is None:
            res.update(status="unavailable", error="TLS handshake failed even without certificate verification.")
            return res
        hop = {"n": n, "url": url, "status_code": resp.status_code, "server": resp.headers.get("Server"),
               "content_type": resp.headers.get("Content-Type"), "ip": ips[0] if ips else None,
               "elapsed_ms": int((datetime.now(timezone.utc) - t0).total_seconds() * 1000),
               "location": resp.headers.get("Location")}
        res["hops"].append(hop)
        if resp.status_code in (301, 302, 303, 307, 308) and hop["location"]:
            nxt = requests.compat.urljoin(url, hop["location"])
            resp.close()
            if url.startswith("https://") and nxt.startswith("http://"):
                res["downgraded_to_http"] = True
            url = nxt
            if n == settings.max_redirects:
                res.update(status="too_many_redirects", error=f"More than {settings.max_redirects} redirects.")
                return res
            continue
        res.update(final_url=url, final_status=resp.status_code)
        if "html" in (resp.headers.get("Content-Type") or "").lower() or not resp.headers.get("Content-Type"):
            body, size = [], 0
            try:
                for chunk in resp.iter_content(8192):
                    body.append(chunk)
                    size += len(chunk)
                    if size >= settings.max_body_bytes:
                        break
            except requests.RequestException:
                pass
            html = b"".join(body).decode(resp.encoding or "utf-8", "replace")
            try:
                res["content"] = analyze_html(html, parse_url(url))
            except URLValidationError:
                res["content"] = analyze_html(html, parsed)
        resp.close()
        return res
    return res


def _resolve(p: ParsedURL, settings) -> list:
    if p.is_ip:
        return [p.host]
    return sorted({i[4][0] for i in run_with_timeout(lambda: socket.getaddrinfo(p.host, None, type=socket.SOCK_STREAM), settings.dns_timeout)})
