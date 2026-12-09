"""Risk level (P1-P4), horizon (quick win / long term / verify) and a
recommended action for each endpoint built by analysis.build().

The rules are deliberately simple and listed in RULES so a reviewer can see
exactly why a row got its level.
"""
from . import analysis as A

P1, P2, P3, P4 = "P1 Critical", "P2 High", "P3 Medium", "P4 Low"
QUICK, LONG, VERIFY = "Quick win", "Long term", "Verify first"

RULES = {
    P1: ["Weak cert crypto (RSA < 2048 or SHA-1/MD5 signature), seen in last 90 days",
         "CA-issued cert confirmed expired, seen in last 90 days",
         "SSLv2/SSLv3 offered",
         "CA-issued, manual renewal, expires within 30 days"],
    P2: ["CA-issued, manual renewal, expires within 90 days or validity > 100 days",
         "Unmanaged cert confirmed expired on a port seen in last 30 days",
         "No TLS 1.2 or 1.3 offered"],
    P3: ["Other CA-issued certs with manual renewal",
         "Unmanaged (self-signed/vendor) certs seen in last 90 days",
         "Expired after last scan (rescan needed)",
         "Legacy OpenSSL (< 3.0) on host"],
    P4: ["Not seen in 90+ days (stale)",
         "Automated renewal; PQC planning only"],
    QUICK: "Cert-only or config change on a modern platform "
           "(OpenSSL 3.x, PQC seen, or TLS 1.2+): reissue, enroll in ACME/CLM, enable PQC",
    LONG: "Needs platform, firmware or library upgrade (OpenSSL < 3.0, no TLS 1.2, "
          "weak crypto on vendor appliance, PQC needs OpenSSL 3.5+)",
    VERIFY: "Data is stale or expiry happened after the last scan: rescan first",
}

ORDER = {P1: 1, P2: 2, P3: 3, P4: 4}


def _tls(e):
    v = e.get("tls_versions") or ""
    return {"modern": "TLSv1.2" in v or "TLSv1.3" in v,
            "tls13": "TLSv1.3" in v,
            "ssl": "SSLv2" in v or "SSLv3" in v,
            "known": bool(v)}


def pqc_readiness(e):
    p = e["platform"]
    if p == A.PLAT_PQC_SEEN:
        return "Ready: offers PQC key exchange"
    if p == A.PLAT_PQC_LIB:
        return "Capable: OpenSSL 3.5+ present, PQC not offered (config)"
    if p == A.PLAT_MODERN:
        return "Upgrade: OpenSSL 3.0-3.4 (needs 3.5+)"
    if p == A.PLAT_LEGACY:
        return "Blocked: OpenSSL < 3.0"
    if p == A.PLAT_NO_PQC:
        return "Not offered: library unknown"
    return "Unknown: not scanned for PQC"


def classify(e):
    t = _tls(e)
    seen = e.get("days_since_seen")
    seen = 9999 if seen is None else seen
    probs = e["problems"]
    weak = any(p.startswith(("RSA-", "SHA1", "MD5")) for p in probs)
    exp_conf = "expired (confirmed at last scan)" in probs
    exp_after = "expired after last scan (rescan to confirm)" in probs
    ca_issued = e["ca_type"] in ("public", "private")
    unmanaged = not ca_issued
    manual = e["automation"] in (A.AUTO_MANUAL, A.AUTO_RENEWED)
    legacy = e["platform"] == A.PLAT_LEGACY
    modern_plat = e["platform"] in (A.PLAT_PQC_SEEN, A.PLAT_PQC_LIB, A.PLAT_MODERN) or t["modern"]
    why = []

    # ---- risk level
    if seen > 90:
        lvl = P4
        why.append(f"not seen for {seen} days")
    elif weak:
        lvl = P1
        why.append("weak cert crypto: " + ", ".join(p for p in probs if p.startswith(("RSA-", "SHA1", "MD5"))))
    elif ca_issued and exp_conf:
        lvl = P1
        why.append("CA-issued cert expired")
    elif t["ssl"]:
        lvl = P1
        why.append(f"SSL offered ({e['tls_versions']})")
    elif ca_issued and manual and 0 <= e["days_left"] <= 30:
        lvl = P1
        why.append(f"manual renewal, expires in {e['days_left']} days")
    elif ca_issued and manual and (e["days_left"] <= 90 or e["validity_days"] > 100):
        lvl = P2
        why.append("manual renewal; " + (f"expires in {e['days_left']} days"
                                         if e["days_left"] <= 90 else
                                         f"{e['validity_days']}-day validity exceeds 100-day limit"))
    elif unmanaged and exp_conf and seen <= 30:
        lvl = P2
        why.append(f"{e['ca_type']} cert expired on a live port")
    elif t["known"] and not t["modern"]:
        lvl = P2
        why.append(f"no TLS 1.2/1.3 ({e['tls_versions']})")
    elif ca_issued and manual:
        lvl = P3
        why.append("manual renewal")
    elif exp_after:
        lvl = P3
        why.append("expired after last scan")
    elif unmanaged:
        lvl = P3
        why.append(f"{e['ca_type']} cert, not managed by your PKI")
    elif legacy:
        lvl = P3
        why.append("legacy OpenSSL")
    else:
        lvl = P4
        why.append("automated renewal; PQC planning")

    # ---- horizon
    if seen > 90 or (exp_after and lvl != P1):
        hz = VERIFY
    elif legacy or (t["known"] and not t["modern"]) or (weak and e["ca_type"] == "vendor-default"):
        hz = LONG
    elif modern_plat or e["platform"] in (A.PLAT_UNKNOWN, A.PLAT_NO_PQC):
        hz = QUICK
    else:
        hz = LONG

    # ---- action
    acts = []
    if hz == VERIFY:
        acts.append("Rescan to confirm the asset and cert are current")
    if weak or exp_conf:
        acts.append("Replace cert: RSA 2048+/ECDSA P-256, SHA-256+" if weak else "Replace expired cert")
    if unmanaged:
        acts.append("Issue from enterprise CA and enroll in CLM" if e["ca_type"] == "self-signed"
                    else "Replace vendor default cert with enterprise-CA cert (check vendor support)")
    elif manual:
        acts.append("Enroll in CLM / ACME for automated renewal")
    v = e.get("tls_versions") or ""
    if t["ssl"] or (t["known"] and not t["modern"]):
        acts.append("Disable SSL/TLS 1.0-1.1 and enable TLS 1.2+ (1.3 for PQC)")
    elif "TLSv1.0" in v or "TLSv1.1" in v:
        acts.append("Disable TLS 1.0/1.1 (still enabled alongside 1.2)")
    if t["modern"] and not t["tls13"]:
        acts.append("Enable TLS 1.3 (needed for hybrid PQC key exchange)")
    if legacy:
        acts.append("Upgrade OS/app to OpenSSL 3.5+ (prereq for automation agents and PQC)")
    if e["platform"] == A.PLAT_PQC_LIB:
        acts.append("Enable hybrid PQC key exchange (X25519MLKEM768) - library already supports it")
    elif e["platform"] == A.PLAT_MODERN:
        acts.append("Plan OpenSSL 3.5+ upgrade for PQC")
    return {
        "risk_level": lvl,
        "priority_rank": ORDER[lvl],
        "horizon": hz,
        "why": "; ".join(why),
        "recommended_action": "; ".join(dict.fromkeys(acts)) or "Monitor",
        "pqc_readiness": pqc_readiness(e),
    }


def apply(endpoints):
    for e in endpoints:
        e.update(classify(e))
    return endpoints
