"""Who signed this certificate, and is that expected? (no third-party libraries)

Corporate TLS inspection re-signs every site with the company's own CA, which is installed in the OS trust
store. A browser accepts that, so a security tool must not report it as an attack. This module classifies the
issuer instead of blindly flagging "not a public CA". It cannot prove a company root is legitimate: it names the
issuer and tells the analyst to verify it with IT.
"""

import ipaddress
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

# well-known public CAs (matched as lowercase substrings of the issuer text)
PUBLIC_CA_HINTS = (
    "digicert", "let's encrypt", "isrg", "internet security research group", "globalsign", "sectigo", "comodo",
    "usertrust", "amazon", "google trust services", "gts ", "microsoft", "entrust", "godaddy", "starfield",
    "cloudflare", "baltimore", "ssl.com", "identrust", "actalis", "certum", "telia", "quovadis", "swisssign",
    "harica", "buypass", "zerossl", "apple", "thawte", "geotrust", "rapidssl", "verisign", "symantec",
    "affirmtrust", "trustwave", "network solutions", "certigna", "disig", "e-tugra", "ssl corporation",
)
# vendors whose products re-sign traffic (TLS / SSL inspection)
INSPECTION_VENDORS = (
    "fortinet", "fortigate", "zscaler", "palo alto", "forcepoint", "blue coat", "bluecoat", "mcafee web",
    "sophos", "netskope", "check point", "iboss", "barracuda", "watchguard", "sonicwall", "cisco umbrella",
    "cisco ironport", "ironport", "websense", "trend micro", "kaspersky", "bitdefender", "eset ssl", "avast",
    "gateway ca", "lightspeed", "smoothwall", "untangle", "squid", "mitmproxy",
)
_INTERNAL_SUFFIX = (".local", ".lan", ".corp", ".internal", ".intranet", ".home", ".localdomain", ".private")


def is_internal_host(host: str) -> bool:
    try:
        ip = ipaddress.ip_address(host)
        return ip.is_private or ip.is_loopback or ip.is_link_local
    except ValueError:
        h = host.lower()
        return "." not in h or h.endswith(_INTERNAL_SUFFIX)


def issuer_org(issuer: str) -> str:
    """Organisation (O=) or common name (CN=) out of 'C=US, O=DigiCert Inc, CN=DigiCert TLS RSA' text."""
    parts = dict(p.strip().split("=", 1) for p in issuer.split(", ") if "=" in p)
    return parts.get("organizationName") or parts.get("O") or parts.get("commonName") or parts.get("CN") or issuer


def classify_trust(host: str, issuer: str) -> Dict[str, str]:
    """Classify a certificate this PC ACCEPTED (it chains to a root in the OS trust store)."""
    low = issuer.lower()
    org = issuer_org(issuer)
    if any(h in low for h in PUBLIC_CA_HINTS):
        return {"trust": "public-ca", "issuer_org": org, "inspection_vendor": "", "trust_note": ""}
    vendor = next((v for v in INSPECTION_VENDORS if v in low), "")
    if vendor:
        return {"trust": "corporate-inspection", "issuer_org": org, "inspection_vendor": vendor,
                "trust_note": f"The certificate was re-signed by '{org}' (TLS inspection). This PC trusts that root, so it is "
                              "expected on a company network. Not an attack."}
    if is_internal_host(host):
        return {"trust": "internal-ca", "issuer_org": org, "inspection_vendor": "",
                "trust_note": f"Issued by '{org}', an internal CA that this PC trusts (normal for internal servers)."}
    return {"trust": "private-ca-trusted", "issuer_org": org, "inspection_vendor": "",
            "trust_note": f"Issued by '{org}', a CA that this PC trusts but that is not a well-known public CA. Typical of "
                          "corporate TLS inspection or a company CA. Confirm with IT if you do not expect it."}


# OpenSSL verify codes -> what they mean for the report
VERIFY_EXPIRED = {10}
VERIFY_NOT_YET_VALID = {9}
VERIFY_NAME = {62, 64}
VERIFY_UNTRUSTED = {18, 19, 20, 21}


def classify_failure(host: str, verify_code: Optional[int], message: str, issuer: str) -> Dict[str, str]:
    """Classify a certificate this PC REJECTED."""
    org = issuer_org(issuer) if issuer else ""
    low = issuer.lower()
    vendor = next((v for v in INSPECTION_VENDORS if v in low), "")
    if verify_code in VERIFY_EXPIRED:
        return {"cert_status": "EXPIRED", "trust": "expired", "issuer_org": org, "inspection_vendor": "",
                "trust_note": "The certificate has expired."}
    if verify_code in VERIFY_NOT_YET_VALID:
        return {"cert_status": "INVALID_CERT", "trust": "not-yet-valid", "issuer_org": org, "inspection_vendor": "",
                "trust_note": "The certificate is not valid yet. Check this computer's date and time first."}
    if verify_code in VERIFY_NAME:
        return {"cert_status": "INVALID_CERT", "trust": "name-mismatch", "issuer_org": org, "inspection_vendor": "",
                "trust_note": "The certificate was issued for a different name than the one requested."}
    if verify_code in VERIFY_UNTRUSTED or not verify_code:
        if vendor:
            note = (f"The certificate was re-signed by '{org}' (TLS inspection) but its root is NOT installed on this computer. "
                    "Install the company root certificate (ask IT); this is not necessarily an attack.")
        elif is_internal_host(host):
            note = f"Signed by '{org or 'an unknown CA'}', which this computer does not trust (private CA or self-signed server)."
        else:
            note = (f"Signed by '{org or 'an unknown CA'}', which this computer does not trust. Possible causes: TLS inspection "
                    "whose root is missing, a captive-portal page, or an interception attempt. Compare with another network "
                    "before concluding.")
        return {"cert_status": "UNTRUSTED_ISSUER", "trust": "untrusted-issuer", "issuer_org": org,
                "inspection_vendor": vendor, "trust_note": note}
    return {"cert_status": "INVALID_CERT", "trust": "invalid", "issuer_org": org, "inspection_vendor": "",
            "trust_note": f"Certificate verification failed: {message}"}


# --------------------------------------------------------------------------- minimal DER reader
# Needed because an unverified handshake only gives the raw certificate bytes. Reads issuer, subject, validity.
_OIDS = {b"\x55\x04\x03": "CN", b"\x55\x04\x06": "C", b"\x55\x04\x07": "L", b"\x55\x04\x08": "ST",
         b"\x55\x04\x0a": "O", b"\x55\x04\x0b": "OU"}


def _tlv(data: bytes, pos: int) -> Tuple[int, int, int, int]:
    """(tag, content_start, content_end, next_pos)"""
    tag = data[pos]
    length = data[pos + 1]
    start = pos + 2
    if length & 0x80:
        n = length & 0x7F
        length = int.from_bytes(data[start:start + n], "big")
        start += n
    return tag, start, start + length, start + length


def _children(data: bytes, start: int, end: int) -> List[Tuple[int, int, int]]:
    out, pos = [], start
    while pos < end:
        tag, s, e, nxt = _tlv(data, pos)
        out.append((tag, s, e))
        pos = nxt
    return out


def _name(data: bytes, start: int, end: int) -> str:
    parts = []
    for _, s, e in _children(data, start, end):          # each RDN (SET)
        for _, s2, e2 in _children(data, s, e):          # AttributeTypeAndValue (SEQUENCE)
            kids = _children(data, s2, e2)
            if len(kids) == 2:
                oid = data[kids[0][1]:kids[0][2]]
                if oid in _OIDS:
                    parts.append(f"{_OIDS[oid]}={data[kids[1][1]:kids[1][2]].decode('utf-8', 'replace')}")
    return ", ".join(parts)


def _time(data: bytes, tag: int, s: int, e: int) -> Optional[datetime]:
    text = data[s:e].decode("ascii", "ignore")
    try:
        if tag == 0x17:  # UTCTime
            year = int(text[:2])
            year += 2000 if year < 50 else 1900
            return datetime(year, int(text[2:4]), int(text[4:6]), int(text[6:8]), int(text[8:10]), tzinfo=timezone.utc)
        return datetime(int(text[:4]), int(text[4:6]), int(text[6:8]), int(text[8:10]), int(text[10:12]), tzinfo=timezone.utc)
    except (ValueError, IndexError):
        return None


def read_certificate(der: bytes) -> Dict[str, Any]:
    """issuer, subject (text) and not_after from DER bytes; {} if it cannot be read."""
    try:
        _, s, e, _ = _tlv(der, 0)
        _, ts, te, _ = _tlv(der, s)                 # tbsCertificate
        kids = _children(der, ts, te)
        i = 1 if der[kids[0][1] - 2] == 0xA0 else 0  # optional [0] version
        # serial, sigalg, issuer, validity, subject
        issuer = _name(der, kids[i + 2][1], kids[i + 2][2])
        validity = _children(der, kids[i + 3][1], kids[i + 3][2])
        subject = _name(der, kids[i + 4][1], kids[i + 4][2])
        return {"issuer": issuer, "subject": subject,
                "not_before": _time(der, validity[0][0], validity[0][1], validity[0][2]),
                "not_after": _time(der, validity[1][0], validity[1][1], validity[1][2])}
    except (IndexError, ValueError):
        return {}
