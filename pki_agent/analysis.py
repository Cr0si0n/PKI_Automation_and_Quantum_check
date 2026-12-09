"""Build a per-endpoint PKI readiness view from Tenable findings.

An endpoint is one asset + port that presents a TLS certificate (plugin 10863).
Each endpoint is scored on four independent signals, then given one primary
bucket that says what to do next.

Signals
  automation : is renewal likely automated?  (inferred, see AUTOMATION_*)
  platform   : can the stack do post-quantum?  (PQC key exchange seen on the
               port, else the newest OpenSSL found on the host)
  cert       : key type/size, signature hash, validity, days left
  ca_type    : public CA, private CA or self-signed

Everything here is a heuristic over scan data. It says what the evidence
suggests, not what is certain.
"""
import datetime as dt
import re
import warnings
from collections import Counter, defaultdict

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa

warnings.filterwarnings("ignore", module="cryptography")
warnings.filterwarnings("ignore", category=UserWarning)

PLUGINS = {
    "cert": "10863",          # SSL Certificate Information
    "pqc_no": "277650",       # Remote Services Not Using Post-Quantum Ciphers
    "pqc_yes": "277653",      # Remote Services Using Post-Quantum Ciphers
    "tls_versions": "56984",  # SSL / TLS Versions Supported
    "openssl": ["168149", "168007", "50845", "57323"],  # OpenSSL detection
}
EXTRA = ("asset_name,asset_class,port,protocol,state,detection_output,"
         "first_observed_at,last_observed_at,ipv4_addresses")

# Issuers that issue through ACME, so their certs are almost always automated.
ACME_ISSUERS = ["let's encrypt", "zerossl", "google trust services", "buypass"]
# Publicly trusted CAs (organisation names, lower-case substrings).
PUBLIC_CAS = ACME_ISSUERS + [
    "digicert", "sectigo", "comodo", "globalsign", "entrust", "godaddy",
    "starfield", "amazon", "microsoft corporation", "identrust", "thawte",
    "geotrust", "rapidssl", "certum", "ssl corporation", "ssl.com", "actalis",
    "quovadis", "network solutions", "trustwave", "swisssign", "harica",
    "telia", "cloudflare", "apple inc", "gts", "verisign", "symantec",
]

AUTO_LIKELY = "likely automated"
AUTO_RENEWED = "renewed, method unknown"
AUTO_MANUAL = "likely manual"
AUTO_NA = "not managed by your PKI"

PLAT_PQC_SEEN = "PQC key exchange offered"
PLAT_PQC_LIB = "PQC-capable OpenSSL (3.5+) on host"
PLAT_MODERN = "OpenSSL 3.0-3.4 on host (upgrade for PQC)"
PLAT_LEGACY = "legacy OpenSSL (<3.0) on host"
PLAT_NO_PQC = "no PQC offered, library unknown"
PLAT_UNKNOWN = "unknown"

B_FIX = "FIX_NOW"
B_SELF = "UNMANAGED"
B_UPGRADE = "UPGRADE_PLATFORM"
B_AUTOMATE = "AUTOMATE_RENEWAL"
B_AUTO_NO_PQC = "AUTOMATED_NEEDS_PQC"
B_READY = "READY"
BUCKET_HELP = {
    B_FIX: "RSA < 2048 bits, SHA-1/MD5 signature, or a CA-issued cert confirmed "
           "expired at the last scan. Replace now.",
    B_SELF: "Self-signed or vendor/device default cert, not issued by your PKI "
            "(expired or not). Bring under a managed CA before you can automate it.",
    B_UPGRADE: "Legacy crypto library (OpenSSL < 3.0). Platform upgrade needed "
               "for both automation tooling and PQC.",
    B_AUTOMATE: "CA-issued, renewal looks manual. At risk as validity drops "
                "to 100 days (Mar 2027) and 47 days (Mar 2029).",
    B_AUTO_NO_PQC: "Renewal looks automated, but no evidence the stack can do "
                   "post-quantum yet.",
    B_READY: "Renewal looks automated and the stack offers or supports PQC.",
}
BUCKET_ORDER = [B_FIX, B_SELF, B_UPGRADE, B_AUTOMATE, B_AUTO_NO_PQC, B_READY]


def _ts(s):
    return dt.datetime.fromisoformat(s.replace("Z", "+00:00")) if s else None


def _ver_tuple(v):
    m = re.match(r"(\d+)\.(\d+)\.(\d+)", v or "")
    return tuple(int(x) for x in m.groups()) if m else None


def _org(name):
    for oid in (x509.NameOID.ORGANIZATION_NAME, x509.NameOID.COMMON_NAME):
        vals = [a.value for a in name.get_attributes_for_oid(oid) if str(a.value).strip()]
        if vals:
            return vals[0]
    return name.rfc4514_string() or "(empty issuer)"


def _cn(name):
    cn = name.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
    return cn[0].value if cn else name.rfc4514_string()


def parse_cert(output):
    m = re.search(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
                  output or "", re.S)
    if not m:
        return None
    try:
        c = x509.load_pem_x509_certificate(m.group(0).encode())
    except Exception:
        return None
    k = c.public_key()
    if isinstance(k, rsa.RSAPublicKey):
        key, bits = "RSA", k.key_size
    elif isinstance(k, ec.EllipticCurvePublicKey):
        key, bits = f"EC {k.curve.name}", k.key_size
    elif isinstance(k, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
        key, bits = type(k).__name__.replace("PublicKey", ""), None
    elif isinstance(k, dsa.DSAPublicKey):
        key, bits = "DSA", k.key_size
    else:
        key, bits = type(k).__name__, None
    try:
        sig_hash = c.signature_hash_algorithm.name if c.signature_hash_algorithm else "none"
    except Exception:
        sig_hash = "unknown"
    try:
        sans = c.extensions.get_extension_for_class(
            x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
    except Exception:
        sans = []
    return {
        "subject_cn": _cn(c.subject),
        "sans": sans[:10],
        "issuer": _org(c.issuer),
        "issuer_cn": _cn(c.issuer),
        "self_signed": c.issuer == c.subject or _cn(c.issuer) == _cn(c.subject),
        "not_before": c.not_valid_before_utc,
        "not_after": c.not_valid_after_utc,
        "validity_days": (c.not_valid_after_utc - c.not_valid_before_utc).days,
        "key": key,
        "key_bits": bits,
        "sig_hash": sig_hash,
        "serial": format(c.serial_number, "x")[-16:],
    }


# Device/vendor factory CAs and platform CAs: certs your enterprise PKI does not
# manage. Lower-case substrings of the issuer organisation / CN.
VENDOR_CAS = [
    "tenable", "nessus users", "nnm users", "lce users", "pvs users",
    "fortinet", "splunk", "synology", "buffalo", "hewlett packard", "dell inc",
    "ubiquiti", "vmware", "cisco", "citrix", "palo alto", "polycom", "hcl",
    "juniper", "check point", "netgear", "aruba", "sophos", "f5 networks",
    "windows admin center", "example organization", "mycompany",
    "internet widgits", "default company", "someorganization",
    "etcd-ca", "minikubeca", "kubernetes", "-k8s-ca", "demo class",
]
_ADCS = re.compile(r"^[\w.-]+-ca(-\d+)?$")
_HEX_ID = re.compile(r"^[0-9a-f]{32}$")
_IP = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
_HOSTNAME = re.compile(r"^[a-z0-9-]+(\.[a-z0-9-]+)+$")


def _ca_type(cert):
    if cert["self_signed"]:
        return "self-signed"
    iss = cert["issuer"].lower()
    if any(p in iss for p in PUBLIC_CAS):
        return "public"
    # AD CS enterprise CAs are named <host>-CA[-n]; they are your PKI, even if
    # the host name contains a vendor word. Kubernetes CAs are excluded.
    if _ADCS.match(iss) and not any(k in iss for k in ("etcd", "k8s", "kube")):
        return "private"
    if (any(v in iss for v in VENDOR_CAS) or _HEX_ID.match(iss) or _IP.match(iss)
            or _HOSTNAME.match(iss)):
        return "vendor-default"
    return "private"


def _automation(cert, first_seen):
    if cert["self_signed"]:
        return AUTO_NA, "issuer equals subject"
    if _ca_type(cert) == "vendor-default":
        return AUTO_NA, f"vendor/device default CA ({cert['issuer']})"
    iss = cert["issuer"].lower()
    renewed = first_seen and cert["not_before"] > first_seen + dt.timedelta(days=1)
    if any(a in iss for a in ACME_ISSUERS):
        return AUTO_LIKELY, f"ACME issuer ({cert['issuer']})"
    if cert["validity_days"] <= 100:
        return AUTO_LIKELY, f"short validity ({cert['validity_days']} days)"
    if renewed and cert["validity_days"] <= 200:
        return AUTO_LIKELY, "replaced since first seen, validity <= 200 days"
    if renewed:
        return AUTO_RENEWED, "replaced since first seen, long validity"
    return AUTO_MANUAL, f"{cert['validity_days']}-day cert, no replacement observed"


def _live(findings):
    return [f for f in findings if f.get("state") != "FIXED"]


def _ep(f):
    return f.get("extra_properties", {})


def build(client, now=None):
    """Pull findings from Tenable and return (endpoints, meta)."""
    now = now or dt.datetime.now(dt.timezone.utc)
    raw = {k: client.findings_by_plugin(v, EXTRA)
           for k, v in PLUGINS.items() if k != "openssl"}
    raw["openssl"] = []
    for pid in PLUGINS["openssl"]:
        raw["openssl"] += client.findings_by_plugin(pid, EXTRA)

    # PQC per asset+port
    pqc = {}
    for f in _live(raw["pqc_no"]):
        e = _ep(f)
        pqc[(f["asset_id"], e.get("port"))] = {"offers_pqc": False, "kex": []}
    for f in _live(raw["pqc_yes"]):
        e = _ep(f)
        out = e.get("detection_output") or ""
        kex = [l.strip() for l in out.splitlines()
               if l.startswith(("\t", "  ")) and l.strip()]
        pqc[(f["asset_id"], e.get("port"))] = {"offers_pqc": True, "kex": kex}

    tls = {}
    for f in _live(raw["tls_versions"]):
        e = _ep(f)
        m = re.search(r"supports (\S+?)\.?\s*$", e.get("detection_output") or "", re.M)
        if m:
            tls[(f["asset_id"], e.get("port"))] = m.group(1)

    # OpenSSL: newest version per host, and per-port banner if any
    ossl_host, ossl_port = {}, {}
    for f in _live(raw["openssl"]):
        e = _ep(f)
        out = e.get("detection_output") or ""
        vers = [v for v in re.findall(r"(?:Version|Reported version)\s*:\s*([0-9][\w.\-]*)", out)
                if _ver_tuple(v)]
        vers += [v for v in re.findall(r"OpenSSL/([0-9][\w.\-]*)", out) if _ver_tuple(v)]
        if not vers:
            continue
        best = max(vers, key=_ver_tuple)
        a = f["asset_id"]
        if a not in ossl_host or _ver_tuple(best) > _ver_tuple(ossl_host[a]):
            ossl_host[a] = best
        if "OpenSSL/" in out and e.get("port"):
            ossl_port[(a, e.get("port"))] = best

    endpoints, unparsed = [], 0
    for f in _live(raw["cert"]):
        e = _ep(f)
        cert = parse_cert(e.get("detection_output"))
        if not cert:
            unparsed += 1
            continue
        key = (f["asset_id"], e.get("port"))
        first_seen = _ts(e.get("first_observed_at"))
        auto, auto_why = _automation(cert, first_seen)
        p = pqc.get(key)
        lib = ossl_port.get(key) or ossl_host.get(f["asset_id"])
        lv = _ver_tuple(lib)
        if p and p["offers_pqc"]:
            plat = PLAT_PQC_SEEN
        elif lv and lv >= (3, 5, 0):
            plat = PLAT_PQC_LIB
        elif lv and lv >= (3, 0, 0):
            plat = PLAT_MODERN
        elif lv:
            plat = PLAT_LEGACY
        elif p:
            plat = PLAT_NO_PQC
        else:
            plat = PLAT_UNKNOWN
        days_left = (cert["not_after"] - now).days
        last_seen = _ts(e.get("last_observed_at"))
        weak, expiry = [], None
        if days_left < 0:
            if last_seen and cert["not_after"] < last_seen:
                expiry = "expired (confirmed at last scan)"
            else:
                expiry = "expired after last scan (rescan to confirm)"
            weak.append(expiry)
        crypto_weak = False
        if cert["key"] == "RSA" and (cert["key_bits"] or 0) < 2048:
            weak.append(f"RSA-{cert['key_bits']}")
            crypto_weak = True
        if cert["sig_hash"] in ("sha1", "md5"):
            weak.append(f"{cert['sig_hash'].upper()} signature")
            crypto_weak = True
        ca_type = _ca_type(cert)
        confirmed_expired = expiry == "expired (confirmed at last scan)"
        unmanaged = ca_type in ("self-signed", "vendor-default")
        if crypto_weak or (confirmed_expired and not unmanaged):
            bucket = B_FIX
        elif unmanaged:
            bucket = B_SELF
        elif plat == PLAT_LEGACY:
            bucket = B_UPGRADE
        elif auto in (AUTO_MANUAL, AUTO_RENEWED):
            bucket = B_AUTOMATE
        elif plat in (PLAT_PQC_SEEN, PLAT_PQC_LIB):
            bucket = B_READY
        else:
            bucket = B_AUTO_NO_PQC
        endpoints.append({
            "asset": e.get("asset_name") or (e.get("ipv4_addresses") or ["?"])[0],
            "asset_id": f["asset_id"],
            "ip": (e.get("ipv4_addresses") or [None])[0],
            "port": e.get("port"),
            "bucket": bucket,
            "automation": auto,
            "automation_reason": auto_why,
            "platform": plat,
            "openssl": lib,
            "pqc_kex": (p or {}).get("kex", []),
            "pqc_scanned": p is not None,
            "tls_versions": tls.get(key),
            "ca_type": ca_type,
            "issuer": cert["issuer"],
            "subject_cn": cert["subject_cn"],
            "sans": cert["sans"],
            "key": f"{cert['key']}-{cert['key_bits']}" if cert["key_bits"] else cert["key"],
            "sig_hash": cert["sig_hash"],
            "validity_days": cert["validity_days"],
            "not_after": cert["not_after"].date().isoformat(),
            "days_left": days_left,
            "problems": weak,
            "exceeds_100_day_limit": ca_type == "public" and cert["validity_days"] > 100,
            "last_seen": (e.get("last_observed_at") or "")[:10],
            "days_since_seen": (now - last_seen).days if last_seen else None,
        })
    meta = {
        "generated_at": now.isoformat(timespec="seconds"),
        "cert_findings": len(raw["cert"]),
        "live_cert_findings": len(_live(raw["cert"])),
        "unparsed_certs": unparsed,
        "pqc_scanned_ports": len(pqc),
        "pqc_offering_ports": sum(1 for v in pqc.values() if v["offers_pqc"]),
        "hosts_with_openssl_version": len(ossl_host),
    }
    return endpoints, meta


# ---------- query helpers used by the agent tools ----------

def summary(endpoints, meta):
    c = lambda k: dict(Counter(e.get(k) for e in endpoints).most_common())
    exp = lambda d: sum(1 for e in endpoints if 0 <= e["days_left"] <= d)
    return {
        "endpoints": len(endpoints),
        "data": meta,
        "by_bucket": {b: {"count": sum(1 for e in endpoints if e["bucket"] == b),
                          "meaning": BUCKET_HELP[b]} for b in BUCKET_ORDER},
        "by_automation": c("automation"),
        "by_platform": c("platform"),
        "by_ca_type": c("ca_type"),
        "by_key": c("key"),
        "expired_confirmed_at_last_scan": sum(
            1 for e in endpoints if "expired (confirmed at last scan)" in e["problems"]),
        "expired_after_last_scan": sum(
            1 for e in endpoints if "expired after last scan (rescan to confirm)" in e["problems"]),
        "not_seen_in_90_days": sum(1 for e in endpoints if (e["days_since_seen"] or 0) > 90),
        "expiring_30d": exp(30),
        "expiring_90d": exp(90),
        "by_risk_level": c("risk_level"),
        "by_horizon": c("horizon"),
        "by_pqc_readiness": c("pqc_readiness"),
        "public_certs_over_100_day_validity": sum(e["exceeds_100_day_limit"] for e in endpoints),
    }


SLIM = ["asset", "ip", "port", "bucket", "automation", "platform", "ca_type", "issuer",
        "subject_cn", "key", "validity_days", "not_after", "days_left", "problems",
        "days_since_seen", "risk_level", "horizon", "why", "recommended_action",
        "pqc_readiness"]


def list_endpoints(endpoints, bucket=None, automation=None, ca_type=None,
                   platform=None, expiring_within_days=None, issuer_contains=None,
                   asset_contains=None, risk_level=None, horizon=None,
                   sort="days_left", limit=25):
    rows = endpoints
    if risk_level:
        rows = [e for e in rows if e.get("risk_level") == risk_level]
    if horizon:
        rows = [e for e in rows if e.get("horizon") == horizon]
    if bucket:
        rows = [e for e in rows if e["bucket"] == bucket]
    if automation:
        rows = [e for e in rows if e["automation"] == automation]
    if ca_type:
        rows = [e for e in rows if e["ca_type"] == ca_type]
    if platform:
        rows = [e for e in rows if e["platform"] == platform]
    if expiring_within_days is not None:
        rows = [e for e in rows if e["days_left"] <= expiring_within_days]
    if issuer_contains:
        rows = [e for e in rows if issuer_contains.lower() in e["issuer"].lower()]
    if asset_contains:
        s = asset_contains.lower()
        rows = [e for e in rows if s in (e["asset"] or "").lower()
                or s in (e["ip"] or "") or s in (e["subject_cn"] or "").lower()]
    rev = sort in ("validity_days",)
    rows = sorted(rows, key=lambda e: (e.get(sort) is None, e.get(sort) or 0 if sort != "asset" else e.get(sort) or ""), reverse=rev)
    return {"matched": len(rows), "showing": min(limit, len(rows)),
            "endpoints": [{k: e[k] for k in SLIM} for e in rows[:limit]]}


def endpoint_detail(endpoints, asset, port=None):
    s = asset.lower()
    rows = [e for e in endpoints if s in (e["asset"] or "").lower()
            or s == (e["ip"] or "") or s in (e["subject_cn"] or "").lower()]
    if port is not None:
        rows = [e for e in rows if e["port"] == port]
    return {"matched": len(rows), "endpoints": rows[:10]}


def issuer_summary(endpoints, top=20):
    g = defaultdict(lambda: Counter())
    for e in endpoints:
        g[(e["issuer"], e["ca_type"])][e["automation"]] += 1
    rows = [{"issuer": i, "ca_type": t, "endpoints": sum(c.values()), "automation": dict(c)}
            for (i, t), c in g.items()]
    rows.sort(key=lambda r: -r["endpoints"])
    return {"issuers": len(rows), "top": rows[:top]}


def policy_impact(endpoints, max_validity_days=100):
    hit = [e for e in endpoints if e["ca_type"] in ("public", "private")
           and e["validity_days"] > max_validity_days]
    by = Counter((e["ca_type"], e["automation"]) for e in hit)
    return {
        "max_validity_days": max_validity_days,
        "ca_issued_certs_over_limit": len(hit),
        "of_which_public": sum(1 for e in hit if e["ca_type"] == "public"),
        "breakdown": [{"ca_type": t, "automation": a, "count": n} for (t, a), n in by.most_common()],
        "note": ("Public TLS certs are capped by the CA/B Forum schedule (200 days "
                 "from Mar 2026, 100 from Mar 2027, 47 from Mar 2029). Private-CA "
                 "certs are not bound by it, but many orgs align internal policy."),
    }
