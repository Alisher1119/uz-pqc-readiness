"""Passive-style PQC readiness probes for one public host.

What it does per domain (every connection is a normal client handshake; no login, no vulnerability probing):
  1. DNS: A, CNAME, MX names, DNSKEY algorithms (DNSSEC), origin ASN via Team Cymru DNS.
  2. TLS 1.3 key-exchange probes with a hand-built ClientHello. We only read the server's first reply
     (ServerHello / HelloRetryRequest / alert) and then close, so no ML-KEM implementation is needed locally.
       pq_pref      offer [X25519MLKEM768, X25519, P-256], key shares for X25519MLKEM768 + X25519 -> which group wins
       mlkem_only   offer only X25519MLKEM768 (0x11EC)               -> supported?
       p256mlkem    offer only SecP256r1MLKEM768 (0x11EB)            -> supported?
       kyber_draft  offer only X25519Kyber768Draft00 (0x6399, pre-standard) -> still supported?
       classic      offer [X25519, P-256] only                       -> baseline: TLS 1.3 at all?
  3. Ordinary TLS handshake with Python ssl: negotiated version/cipher, certificate chain (key type and size,
     signature algorithm, issuer, validity, chain bytes), certificate validation result, HTTP Server header.
  4. Which TLS versions (1.0-1.3) the server accepts.
Optional (off by default): SSH KEXINIT algorithms on port 22.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import os
import secrets
import socket
import ssl
import struct
import time
import warnings

warnings.filterwarnings("ignore", category=DeprecationWarning, module=__name__)

import dns.resolver
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa, x25519, dsa

TIMEOUT = 8.0
GROUPS = {0x001D: "X25519", 0x0017: "secp256r1", 0x0018: "secp384r1", 0x11EC: "X25519MLKEM768",
          0x11EB: "SecP256r1MLKEM768", 0x11ED: "SecP384r1MLKEM1024", 0x6399: "X25519Kyber768Draft00"}
PQ_GROUPS = {0x11EC, 0x11EB, 0x11ED, 0x6399}
HRR_RANDOM = hashlib.sha256(b"HelloRetryRequest").digest()
ALERTS = {40: "handshake_failure", 47: "illegal_parameter", 50: "decode_error", 70: "protocol_version",
          71: "insufficient_security", 80: "internal_error", 112: "unrecognized_name", 109: "missing_extension"}

# ---------------------------------------------------------------- key shares


def _mlkem768_ek() -> bytes:
    """A well-formed ML-KEM-768 encapsulation key (FIPS 203 modulus check passes): 3x256 random
    coefficients < q packed 12-bit, plus a 32-byte seed. We never decapsulate, so it needs no secret key."""
    q, out = 3329, bytearray()
    coeffs = [secrets.randbelow(q) for _ in range(768)]
    for a, b in zip(coeffs[0::2], coeffs[1::2]):
        out += bytes([a & 0xFF, (a >> 8) | ((b & 0x0F) << 4), b >> 4])
    return bytes(out) + secrets.token_bytes(32)


def _x25519() -> bytes:
    return x25519.X25519PrivateKey.generate().public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def _p256() -> bytes:
    return ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)


def key_share(group: int) -> bytes:
    if group == 0x001D:
        return _x25519()
    if group == 0x0017:
        return _p256()
    if group == 0x11EC:            # draft-ietf-tls-ecdhe-mlkem: ML-KEM first, then X25519
        return _mlkem768_ek() + _x25519()
    if group == 0x11EB:            # P-256 first, then ML-KEM
        return _p256() + _mlkem768_ek()
    if group == 0x6399:            # old draft: X25519 first, then Kyber768 (same encoding as ML-KEM ek)
        return _x25519() + _mlkem768_ek()
    raise ValueError(group)

# ---------------------------------------------------------------- ClientHello


def _ext(t: int, body: bytes) -> bytes:
    return struct.pack("!HH", t, len(body)) + body


def client_hello(host: str, groups: list[int], shares: list[int], alpn: bool = True) -> bytes:
    """alpn=True offers http/1.1 (web). Mail probes pass False: some MTAs reject an HTTP ALPN offer
    with alert 120 (no_application_protocol), which would hide their key-exchange answer."""
    ciphers = [0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8,
               0xC013, 0xC014, 0x009C, 0x009D, 0x002F, 0x0035]
    sigalgs = [0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201, 0x0203]
    name = host.encode("idna")
    ks = b"".join(struct.pack("!HH", g, len(d)) + d for g, d in ((g, key_share(g)) for g in shares))
    exts = b"".join([
        _ext(0x0000, struct.pack("!HBH", len(name) + 3, 0, len(name)) + name),
        _ext(0x000B, b"\x01\x00"),
        _ext(0x000A, struct.pack("!H", 2 * len(groups)) + b"".join(struct.pack("!H", g) for g in groups)),
        _ext(0x000D, struct.pack("!H", 2 * len(sigalgs)) + b"".join(struct.pack("!H", s) for s in sigalgs)),
        _ext(0x0010, b"\x00\x09\x08http/1.1") if alpn else b"",
        _ext(0x0017, b""),
        _ext(0x0023, b""),
        _ext(0x002B, b"\x04\x03\x04\x03\x03"),
        _ext(0x002D, b"\x01\x01"),
        _ext(0x0033, struct.pack("!H", len(ks)) + ks),
        _ext(0xFF01, b"\x00"),
    ])
    body = (b"\x03\x03" + secrets.token_bytes(32) + b"\x20" + secrets.token_bytes(32)
            + struct.pack("!H", 2 * len(ciphers)) + b"".join(struct.pack("!H", c) for c in ciphers)
            + b"\x01\x00" + struct.pack("!H", len(exts)) + exts)
    hs = b"\x01" + struct.pack("!I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


def _recv_exact(s: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = s.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("closed")
        buf += chunk
    return buf


def _parse_server_hello(body: bytes) -> dict:
    p = 0
    legacy = struct.unpack_from("!H", body, p)[0]; p += 2
    rnd = body[p:p + 32]; p += 32
    sid_len = body[p]; p += 1 + sid_len
    cipher = struct.unpack_from("!H", body, p)[0]; p += 3
    res = {"kind": "hrr" if rnd == HRR_RANDOM else "server_hello", "cipher": f"0x{cipher:04X}",
           "version": {0x0303: "TLSv1.2", 0x0302: "TLSv1.1", 0x0301: "TLSv1.0"}.get(legacy, hex(legacy))}
    if p + 2 <= len(body):
        ext_len = struct.unpack_from("!H", body, p)[0]; p += 2
        end = p + ext_len
        while p + 4 <= end:
            t, l = struct.unpack_from("!HH", body, p); p += 4
            d = body[p:p + l]; p += l
            if t == 0x002B and l == 2:
                v = struct.unpack("!H", d)[0]
                res["version"] = "TLSv1.3" if v == 0x0304 else hex(v)
            elif t == 0x0033 and l >= 2:
                g = struct.unpack_from("!H", d)[0]
                res["group"] = GROUPS.get(g, f"0x{g:04X}")
                res["pq"] = g in PQ_GROUPS
    return res


def _hello_exchange(s: socket.socket, host: str, groups: list[int], shares: list[int], t0: float,
                    alpn: bool = True) -> dict:
    s.sendall(client_hello(host, groups, shares, alpn))
    hs = b""
    while True:
        hdr = _recv_exact(s, 5)
        ctype, _, rlen = struct.unpack("!BHH", hdr)
        rec = _recv_exact(s, rlen)
        if ctype == 0x15:
            return {"kind": f"alert:{ALERTS.get(rec[1], rec[1])}", "ms": _ms(t0)}
        if ctype != 0x16:
            return {"kind": f"unexpected_record:{ctype}", "ms": _ms(t0)}
        hs += rec
        if len(hs) >= 4:
            mlen = int.from_bytes(hs[1:4], "big")
            if len(hs) >= 4 + mlen:
                if hs[0] != 2:
                    return {"kind": f"unexpected_handshake:{hs[0]}", "ms": _ms(t0)}
                out = _parse_server_hello(hs[4:4 + mlen])
                out["ms"] = _ms(t0)
                return out


def probe_groups(host: str, groups: list[int], shares: list[int], port: int = 443, ip: str | None = None) -> dict:
    """Send one ClientHello, return the server's first answer. Never completes the handshake."""
    t0 = time.perf_counter()
    try:
        with socket.create_connection((ip or host, port), timeout=TIMEOUT) as s:
            return _hello_exchange(s, host, groups, shares, t0)
    except socket.timeout:
        return {"kind": "timeout", "ms": _ms(t0)}
    except (ConnectionError, OSError) as e:
        return {"kind": f"conn_error:{type(e).__name__}", "ms": _ms(t0)}


def _ms(t0: float) -> float:
    return round((time.perf_counter() - t0) * 1000, 1)


PROBES = {
    "pq_pref":     ([0x11EC, 0x001D, 0x0017], [0x11EC, 0x001D]),
    "mlkem_only":  ([0x11EC], [0x11EC]),
    "p256mlkem":   ([0x11EB], [0x11EB]),
    "kyber_draft": ([0x6399], [0x6399]),
    "classic":     ([0x001D, 0x0017], [0x001D]),
}

# ---------------------------------------------------------------- ordinary TLS + certificate


def _key_desc(pub) -> str:
    if isinstance(pub, rsa.RSAPublicKey):
        return f"RSA-{pub.key_size}"
    if isinstance(pub, ec.EllipticCurvePublicKey):
        return f"ECDSA-{pub.curve.name}"
    if isinstance(pub, ed25519.Ed25519PublicKey):
        return "Ed25519"
    if isinstance(pub, ed448.Ed448PublicKey):
        return "Ed448"
    if isinstance(pub, dsa.DSAPublicKey):
        return f"DSA-{pub.key_size}"
    return type(pub).__name__


def _cert_info(der: bytes) -> dict:
    c = x509.load_der_x509_certificate(der)
    try:
        sig = c.signature_algorithm_oid._name
    except Exception:
        sig = c.signature_algorithm_oid.dotted_string
    return {"subject": c.subject.rfc4514_string(), "issuer": c.issuer.rfc4514_string(),
            "key": _key_desc(c.public_key()), "sig_alg": sig, "der_bytes": len(der),
            "not_before": c.not_valid_before_utc.date().isoformat(),
            "not_after": c.not_valid_after_utc.date().isoformat()}


def tls_handshake(host: str, port: int = 443) -> dict:
    """Normal handshake. First with validation; if that fails, again without to still read the certificate."""
    out = {}
    for verify in (True, False):
        ctx = ssl.create_default_context()
        if not verify:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        try:
            with socket.create_connection((host, port), timeout=TIMEOUT) as raw, \
                    ctx.wrap_socket(raw, server_hostname=host) as s:
                out.update(version=s.version(), cipher=s.cipher()[0], verify_ok=verify)
                chain = []
                try:
                    chain = s.get_unverified_chain() or []
                except Exception:
                    pass
                ders = [c if isinstance(c, bytes) else c.public_bytes(ssl._ssl.ENCODING_DER) for c in chain]
                if not ders:
                    ders = [s.getpeercert(binary_form=True)]
                infos = [_cert_info(d) for d in ders if d]
                out["leaf"] = infos[0] if infos else None
                out["chain_len"] = len(infos)
                out["chain_bytes"] = sum(i["der_bytes"] for i in infos)
                out["chain"] = [{k: i[k] for k in ("subject", "key", "sig_alg")} for i in infos[1:]]
                try:
                    s.settimeout(TIMEOUT)
                    s.sendall(f"HEAD / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: pq-readiness-study\r\nConnection: close\r\n\r\n".encode())
                    resp = s.recv(4096).decode("latin-1", "replace")
                    out["http_status"] = resp.split("\r\n", 1)[0][:40]
                    out["server_header"] = next((l.split(":", 1)[1].strip()[:80] for l in resp.split("\r\n")
                                                 if l.lower().startswith("server:")), None)
                except Exception:
                    pass
                return out
        except ssl.SSLCertVerificationError as e:
            out["verify_error"] = (e.verify_message or str(e))[:120]
            continue
        except (ssl.SSLError, OSError) as e:
            out["error"] = f"{type(e).__name__}: {str(e)[:120]}"
            return out
    return out


def tls_versions(host: str, port: int = 443) -> dict:
    res = {}
    for name, v in [("TLSv1.0", ssl.TLSVersion.TLSv1), ("TLSv1.1", ssl.TLSVersion.TLSv1_1),
                    ("TLSv1.2", ssl.TLSVersion.TLSv1_2), ("TLSv1.3", ssl.TLSVersion.TLSv1_3)]:
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            ctx.set_ciphers("ALL:@SECLEVEL=0")
            ctx.minimum_version = ctx.maximum_version = v
        except (ValueError, ssl.SSLError) as e:
            res[name] = "client_cannot_test"
            continue
        try:
            with socket.create_connection((host, port), timeout=TIMEOUT) as raw, \
                    ctx.wrap_socket(raw, server_hostname=host) as s:
                res[name] = s.version() == {"TLSv1.0": "TLSv1"}.get(name, name)
        except ssl.SSLError as e:
            msg = str(e)
            res[name] = "client_cannot_test" if "no protocols available" in msg else False
        except OSError:
            res[name] = None
    return res

# ---------------------------------------------------------------- DNS


_asn_cache: dict[str, dict] = {}


def _txt(name: str) -> list[str]:
    for _ in range(3):  # the local resolvers time out now and then
        try:
            return [b"".join(r.strings).decode() for r in dns.resolver.resolve(name, "TXT", lifetime=TIMEOUT)]
        except dns.resolver.NXDOMAIN:
            return []
        except Exception:
            time.sleep(1)
    return []


def asn_of(ip: str) -> dict:
    if ":" in ip:
        return {}
    t = _txt(".".join(reversed(ip.split("."))) + ".origin.asn.cymru.com")
    if not t:
        return {}
    f = [x.strip() for x in t[0].split("|")]
    asn = f[0].split()[0]
    if asn not in _asn_cache:
        n = _txt(f"AS{asn}.asn.cymru.com")
        _asn_cache[asn] = {"asn": int(asn), "cc": f[2] if len(f) > 2 else None,
                           "as_name": n[0].split("|")[-1].strip() if n else None}
    return _asn_cache[asn]


def dns_info(domain: str, host: str) -> dict:
    out: dict = {}
    try:
        a = dns.resolver.resolve(host, "A", lifetime=TIMEOUT)
        out["a"] = sorted(r.address for r in a)
        out["cname"] = str(a.canonical_name).rstrip(".") if a.canonical_name != a.qname else None
    except Exception as e:
        out["a"] = []
        out["a_error"] = type(e).__name__
    if out["a"]:
        out.update(asn_of(out["a"][0]))
    try:
        out["mx"] = sorted(str(r.exchange).rstrip(".") or "(null MX)" for r in dns.resolver.resolve(domain, "MX", lifetime=TIMEOUT))
    except Exception:
        out["mx"] = []
    try:
        keys = dns.resolver.resolve(domain, "DNSKEY", lifetime=TIMEOUT)
        out["dnskey_algs"] = sorted({int(r.algorithm) for r in keys})
    except Exception:
        out["dnskey_algs"] = []
    return out

# ---------------------------------------------------------------- SSH (optional)


def ssh_kex(host: str, port: int = 22) -> dict:
    try:
        with socket.create_connection((host, port), timeout=TIMEOUT) as s:
            s.settimeout(TIMEOUT)
            buf = b""
            while b"\n" not in buf:
                buf += s.recv(1024)
            banner, rest = buf.split(b"\n", 1)
            s.sendall(b"SSH-2.0-pq_readiness_study\r\n")
            while len(rest) < 5:
                rest += s.recv(4096)
            plen = struct.unpack("!I", rest[:4])[0]
            while len(rest) < 4 + plen:
                rest += s.recv(4096)
            payload = rest[5:4 + plen]
            if payload[0] != 20:
                return {"banner": banner.decode("latin-1").strip(), "error": "no KEXINIT"}
            p, lists = 17, []
            for _ in range(3):
                n = struct.unpack_from("!I", payload, p)[0]; p += 4
                lists.append(payload[p:p + n].decode().split(",")); p += n
            return {"banner": banner.decode("latin-1").strip()[:80], "kex": lists[0], "hostkey": lists[1]}
    except Exception as e:
        return {"error": type(e).__name__}

# ---------------------------------------------------------------- one domain


def scan_domain(domain: str, with_ssh: bool = False) -> dict:
    rec = {"domain": domain, "scanned_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
           "scanner_host": socket.gethostname()}
    host = domain
    c = probe_groups(domain, *PROBES["classic"])
    if c["kind"].startswith(("conn_error", "timeout")):
        alt = probe_groups("www." + domain, *PROBES["classic"])
        if not alt["kind"].startswith(("conn_error", "timeout")):
            host, c = "www." + domain, alt
    rec["host"] = host
    rec["dns"] = dns_info(domain, host)
    rec["probes"] = {"classic": c}
    if c["kind"].startswith(("conn_error", "timeout")):
        rec["reachable"] = False
        return rec
    rec["reachable"] = True
    for name, (g, s) in PROBES.items():
        if name != "classic":
            rec["probes"][name] = probe_groups(host, g, s)
    rec["tls"] = tls_handshake(host)
    rec["versions"] = tls_versions(host)
    if with_ssh:
        rec["ssh"] = ssh_kex(host)
    return rec


def classify(rec: dict) -> str:
    """One label per domain for the paper's main table."""
    if not rec.get("reachable"):
        return "no_https"
    p = rec["probes"]
    # A ServerHello alone is not support: offered only a PQ group, some TLS 1.2 servers answer with
    # RSA key exchange. Count a group only when the ServerHello's key_share names it ("pq" flag).
    if p.get("pq_pref", {}).get("pq") or p.get("mlkem_only", {}).get("pq"):
        return "pq_hybrid"
    if p.get("kyber_draft", {}).get("pq"):
        return "pre_standard_kyber_only"
    if p["classic"].get("version") == "TLSv1.3":
        return "tls13_classical"
    if p["classic"].get("kind") == "server_hello":
        return "tls12_or_older"
    return "tls_error"

# ---------------------------------------------------------------- SMTP (mail servers, port 25)


def _smtp_line(f) -> tuple[int, list[str]]:
    lines = []
    while True:
        l = f.readline(2048).decode("latin-1", "replace").rstrip("\r\n")
        if not l:
            raise ConnectionError("closed")
        lines.append(l)
        if len(l) < 4 or l[3] != "-":
            return int(l[:3]), lines


def _resolve_a(host: str, tries: int = 4) -> str | None:
    """First A record of host, retried: on some networks (seen on a mobile network, 2026-12-15) the system
    resolver fails under parallel load, which made reachable mail servers look unreachable."""
    for i in range(tries):
        try:
            return sorted(r.address for r in dns.resolver.resolve(host, "A", lifetime=TIMEOUT))[0]
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            return None
        except Exception:
            time.sleep(1 + i)
    try:
        return socket.gethostbyname(host)
    except OSError:
        return None


def smtp_probe(mx: str, port: int = 25) -> dict:
    """Connect to a mail server, EHLO, STARTTLS, then send our ClientHello offering X25519MLKEM768 first.
    Reads only the server's first TLS reply; sends no mail. One connection per probe. No ALPN is offered."""
    out: dict = {"mx": mx, "ip": _resolve_a(mx)}
    if not out["ip"]:
        out["pq_pref"] = {"kind": "dns_fail"}
        return out
    for name in ("pq_pref", "mlkem_only"):
        t0 = time.perf_counter()
        try:
            with socket.create_connection((out["ip"], port), timeout=TIMEOUT) as s:
                s.settimeout(TIMEOUT)
                f = s.makefile("rb")
                code, lines = _smtp_line(f)
                out["banner"] = lines[0][:100]
                if code != 220:
                    out[name] = {"kind": f"smtp_{code}"}
                    continue
                s.sendall(b"EHLO pq-readiness-study.invalid\r\n")
                code, lines = _smtp_line(f)
                exts = [l[4:].upper() for l in lines]
                out["starttls_offered"] = any(e.startswith("STARTTLS") for e in exts)
                if not out["starttls_offered"]:
                    out[name] = {"kind": "no_starttls"}
                    s.sendall(b"QUIT\r\n")
                    break
                s.sendall(b"STARTTLS\r\n")
                code, _ = _smtp_line(f)
                if code != 220:
                    out[name] = {"kind": f"starttls_{code}"}
                    continue
                out[name] = _hello_exchange(s, mx, *PROBES[name], t0, alpn=False)
        except socket.timeout:
            out[name] = {"kind": "timeout"}
        except (ConnectionError, OSError, ValueError) as e:
            out[name] = {"kind": f"conn_error:{type(e).__name__}"}
        if out[name]["kind"].startswith(("timeout", "conn_error")):
            break  # port 25 blocked or host down: do not retry
    return out


def classify_mail(m: dict) -> str:
    p = m.get("pq_pref", {})
    k = p.get("kind", "")
    if k == "dns_fail":
        return "mx_unresolved"
    if k.startswith(("timeout", "conn_error")):
        return "unreachable"
    if k == "no_starttls":
        return "no_starttls"
    if p.get("pq") or m.get("mlkem_only", {}).get("pq"):  # see classify(): a ServerHello alone is not support
        return "pq_hybrid"
    if p.get("version") == "TLSv1.3":
        return "tls13_classical"
    if k == "server_hello":
        return "tls12_or_older"
    return "tls_error"
