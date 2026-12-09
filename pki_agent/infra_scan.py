"""Read-only scan of infrastructure code for certificate automation and
post-quantum (PQC) readiness.

For every place TLS is terminated or a certificate is sourced, it answers:

  automation : how the cert is renewed today, and what has to change to
               automate it. Cloud certificate services (AWS ACM, Azure Key
               Vault / managed certs, Google-managed certs) only renew certs
               attached to *cloud-managed* resources (load balancers, CDN,
               API gateways, PaaS). A VM, container or appliance that
               terminates TLS itself needs an ACME client, a CLM agent or
               cert-manager, or must move behind a cloud-managed endpoint.
  pqc        : whether the component can do quantum-safe key exchange
               (hybrid ML-KEM, e.g. X25519MLKEM768) today, judged from its
               TLS policy, configured groups, and crypto library/runtime.

It reads files only: nothing is executed, fetched or changed. Detection is
pattern-based (no full HCL/YAML evaluation), so treat findings as leads to
confirm, not proof. Version rules live in RULES below so they are easy to
review and update.
"""
import os
import re
from dataclasses import dataclass, field, asdict

# --------------------------------------------------------------------------
# Status vocabularies
AUTO_CLOUD = "Automated (cloud-managed cert)"
AUTO_TOOL = "Automated (ACME / cert-manager / CLM)"
AUTO_SWITCH = "Automatable: switch to a managed cert"
AUTO_ADD = "Automatable: add ACME / cert-manager / CLM agent"
AUTO_MOVE = "Needs infra change: self-hosted TLS (cloud cert services can't reach it)"
AUTO_BAKED = "Needs infra change: cert baked into image or repo"
AUTO_INFO = "Info"

PQC_ON = "Quantum-safe key exchange configured"
PQC_DEFAULT = "Likely on by default (stack supports it)"
PQC_CAPABLE = "Capable, but blocked by config"
PQC_UPGRADE = "Needs upgrade"
PQC_LEGACY = "Legacy (old crypto / TLS)"
PQC_UNKNOWN = "Unknown"

SEV = {"critical": 1, "high": 2, "medium": 3, "low": 4, "info": 5}

# --------------------------------------------------------------------------
# Version rules (approximate defaults per release; verify with
# `docker run --rm IMAGE openssl version` or `openssl version` on the host).
RULES = {
    # OS base image -> (OpenSSL major.minor, note)
    "os_openssl": [
        (r"debian:(bullseye|11)", (1, 1), "Debian 11"),
        (r"debian:(bookworm|12)", (3, 0), "Debian 12"),
        (r"debian:(trixie|13)", (3, 5), "Debian 13"),
        (r"(-|:)bullseye", (1, 1), "Debian 11 base"),
        (r"(-|:)bookworm", (3, 0), "Debian 12 base"),
        (r"(-|:)trixie", (3, 5), "Debian 13 base"),
        (r"ubuntu:(18\.04|bionic)", (1, 1), "Ubuntu 18.04"),
        (r"ubuntu:(20\.04|focal)", (1, 1), "Ubuntu 20.04"),
        (r"ubuntu:(22\.04|jammy)", (3, 0), "Ubuntu 22.04"),
        (r"ubuntu:(24\.04|noble)", (3, 0), "Ubuntu 24.04"),
        (r"alpine:?3\.(1[5-8])\b", (3, 0), "Alpine 3.15-3.18"),
        (r"alpine:?3\.(19|20|21)\b", (3, 3), "Alpine 3.19-3.21"),
        (r"alpine:?3\.(2[2-9])\b", (3, 5), "Alpine 3.22+"),
        (r"(ubi|rhel|rockylinux|almalinux|centos)[^:]*:?8", (1, 1), "RHEL 8 family"),
        (r"(ubi|rhel|rockylinux|almalinux|centos)[^:]*:?9", (3, 2), "RHEL 9 family (3.0-3.2)"),
        (r"amazonlinux:2023", (3, 2), "Amazon Linux 2023 (3.0-3.2)"),
        (r"amazonlinux:2\b", (1, 0), "Amazon Linux 2"),
    ],
    "go_pqc_min": (1, 24),      # crypto/tls offers X25519MLKEM768 by default
    "java_tls_pqc_min": 27,     # JEP 527: hybrid TLS 1.3 key exchange by default
    "java_mlkem_api_min": 24,   # JEP 496/497: ML-KEM / ML-DSA APIs
    "dotnet_pqc_api_min": 10,   # MLKem / MLDsa classes (OS crypto must support them)
    "openssl_pqc_min": (3, 5),  # ML-KEM, ML-DSA; X25519MLKEM768 in default groups
}

CERT_EXT = (".pem", ".crt", ".cer", ".key", ".pfx", ".p12", ".jks", ".keystore")
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", ".terraform", "vendor"}
HOST_RE = re.compile(r"\b(?:\*\.)?(?:[a-z0-9-]+\.)+[a-z]{2,}\b", re.I)


@dataclass
class Finding:
    file: str
    line: int
    platform: str            # aws-alb, azure-appgw, gcp-lb, k8s-ingress, nginx, ...
    component: str           # resource name / server name / image
    category: str            # tls-endpoint, cert-source, crypto-stack, secret
    severity: str
    automation: str
    automation_detail: str
    pqc: str
    pqc_detail: str
    hostnames: list = field(default_factory=list)

    def row(self):
        d = asdict(self)
        d["hostnames"] = ", ".join(self.hostnames)
        return d


# --------------------------------------------------------------------------
# helpers

def _ver(s, parts=2):
    m = re.match(r"(\d+)(?:\.(\d+))?(?:\.(\d+))?", s or "")
    if not m:
        return None
    return tuple(int(x or 0) for x in m.groups()[:parts])


def _line(text, pos):
    return text.count("\n", 0, pos) + 1


def _blocks(text, rtype):
    """Yield (name, body, line) for Terraform `resource "rtype" "name" {...}`."""
    for m in re.finditer(r'resource\s+"%s"\s+"([^"]+)"\s*\{' % re.escape(rtype), text):
        depth, i = 1, m.end()
        while i < len(text) and depth:
            depth += {"{": 1, "}": -1}.get(text[i], 0)
            i += 1
        yield m.group(1), text[m.end():i - 1], _line(text, m.start())


def _attr(body, name):
    m = re.search(r'^\s*%s\s*=\s*"?([^"\n]+?)"?\s*$' % re.escape(name), body, re.M)
    return m.group(1).strip() if m else None


NOT_HOST_SUFFIX = (".arn", ".id", ".name", ".pfx", ".p12", ".tf", ".pem", ".crt", ".cer",
                   ".key", ".conf", ".yaml", ".yml", ".json", ".jar", ".xml", ".properties",
                   ".secret", ".cert", ".value", ".domain", ".zone", ".dns")
NOT_HOST_DOMAINS = ("vault.azure.net", "amazonaws.com", "letsencrypt.org", "googleapis.com",
                    "cert-manager.io", "kubernetes.io", "k8s.io", "example.org")


def _hosts(s):
    out = set()
    for h in HOST_RE.findall(s or ""):
        h = h.lower()
        if h.endswith(NOT_HOST_SUFFIX) or h.endswith(NOT_HOST_DOMAINS) or re.match(r"^\d", h):
            continue
        out.add(h)
    return sorted(out)


ALL_PROTOS = ["SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"]


def _protocols(spec, style):
    """Enabled protocol set from an nginx ssl_protocols list or Apache SSLProtocol line."""
    if style == "nginx":
        return {t for t in spec.split() if t in ALL_PROTOS + ["SSLv2"]}
    enabled = set()
    for t in spec.split():
        sign, name = (t[0], t[1:]) if t[0] in "+-" else ("+", t)
        names = ALL_PROTOS if name.lower() == "all" else [name]
        for n in names:
            (enabled.add if sign == "+" else enabled.discard)(n)
    return enabled


def _proto_verdict(enabled):
    old = sorted(enabled & {"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"})
    return old, "TLSv1.3" in enabled


def _openssl_pqc(ver, explicit_groups=None):
    """Classify a stack by its OpenSSL version and any explicit group list."""
    if explicit_groups is not None:
        if re.search(r"mlkem", explicit_groups, re.I):
            return PQC_ON, f"Groups include ML-KEM: {explicit_groups.strip()}"
        if ver and ver >= RULES["openssl_pqc_min"]:
            return PQC_CAPABLE, (f"OpenSSL {ver[0]}.{ver[1]} supports X25519MLKEM768, but the "
                                 f"configured groups ({explicit_groups.strip()}) leave it out. "
                                 "Add X25519MLKEM768 first.")
    if ver is None:
        return PQC_UNKNOWN, "Crypto library version not found in code; check `openssl version`."
    if ver >= RULES["openssl_pqc_min"]:
        return PQC_DEFAULT, (f"OpenSSL {ver[0]}.{ver[1]}: X25519MLKEM768 is in the default "
                             "groups with TLS 1.3. ML-DSA certificates are also possible.")
    if ver >= (3, 0):
        return PQC_UPGRADE, f"OpenSSL {ver[0]}.{ver[1]} has no ML-KEM; needs OpenSSL 3.5+."
    return PQC_LEGACY, f"OpenSSL {ver[0]}.{ver[1]} is end of life; no ML-KEM or TLS 1.3 PQC."


def image_stack(image):
    """Best-effort crypto stack for a container image reference."""
    img = image.lower()
    for pat, ver, note in RULES["os_openssl"]:
        if re.search(pat, img):
            return {"kind": "openssl", "version": ver, "note": note}
    m = re.match(r"(?:.*/)?golang:(\d+\.\d+)", img)
    if m:
        return {"kind": "go", "version": _ver(m.group(1)), "note": f"Go {m.group(1)}"}
    m = re.match(r"(?:.*/)?(eclipse-temurin|openjdk|amazoncorretto|ibm-semeru-runtimes|"
                 r"sapmachine|azul/zulu-openjdk)[^:]*:(\d+)", img)
    if m:
        return {"kind": "java", "version": (int(m.group(2)),), "note": f"Java {m.group(2)}"}
    m = re.search(r"dotnet/(?:aspnet|runtime|sdk)[^:]*:(\d+)", img)
    if m:
        return {"kind": "dotnet", "version": (int(m.group(1)),), "note": f".NET {m.group(1)}"}
    if re.search(r"(:latest$|^[^:]+$)", img):
        return {"kind": "unknown", "version": None,
                "note": "Unpinned tag; pin a version so the crypto stack is known"}
    return {"kind": "unknown", "version": None, "note": "Base image not in the rules table"}


def stack_pqc(stack):
    k, v = stack["kind"], stack["version"]
    if k == "openssl":
        return _openssl_pqc(v)
    if k == "go":
        if v and v >= RULES["go_pqc_min"]:
            return PQC_DEFAULT, (f"{stack['note']}: crypto/tls offers X25519MLKEM768 by default "
                                 "unless Config.CurvePreferences overrides it.")
        return PQC_UPGRADE, f"{stack['note']}: upgrade to Go 1.24+ for default PQC key exchange."
    if k == "java":
        n = v[0]
        if n >= RULES["java_tls_pqc_min"]:
            return PQC_DEFAULT, f"Java {n}: hybrid TLS 1.3 key exchange is on by default (JEP 527)."
        if n >= RULES["java_mlkem_api_min"]:
            return PQC_UPGRADE, (f"Java {n} has ML-KEM/ML-DSA APIs but its TLS stack has no "
                                 "hybrid key exchange until JDK 27, unless TLS is terminated "
                                 "in front of it.")
        return PQC_UPGRADE, f"Java {n}: no ML-KEM; needs JDK 27 for PQC TLS (or terminate TLS upstream)."
    if k == "dotnet":
        n = v[0]
        if n >= RULES["dotnet_pqc_api_min"]:
            return PQC_DEFAULT, (f".NET {n} has ML-KEM/ML-DSA APIs; TLS key exchange follows the "
                                 "OS stack (OpenSSL 3.5+ on Linux).")
        return PQC_UPGRADE, f".NET {n}: no PQC APIs; .NET 10+ and an OpenSSL 3.5+ base image needed."
    return PQC_UNKNOWN, stack["note"]


# --------------------------------------------------------------------------
# detectors: each takes (relpath, text) and returns [Finding]

def scan_terraform(rel, text):
    out = []
    acm = {name: body for name, body, _ in _blocks(text, "aws_acm_certificate")}

    def acm_status(ref):
        m = re.search(r"aws_acm_certificate\.([\w-]+)", ref or "")
        if not m:
            if ref and "arn:aws:acm" in ref:
                return AUTO_INFO, "Hard-coded ACM ARN: check in ACM whether it is imported."
            return AUTO_INFO, "Certificate reference not resolved in this repo."
        body = acm.get(m.group(1), "")
        if re.search(r"private_key|certificate_body", body):
            return AUTO_SWITCH, ("Imported into ACM: imported certs never auto-renew. Request an "
                                 "ACM-issued cert (validation_method = \"DNS\") or issue from ACM "
                                 "Private CA instead.")
        if "certificate_authority_arn" in body:
            return AUTO_CLOUD, "Issued by ACM Private CA: ACM renews it automatically."
        vm = _attr(body, "validation_method") or ""
        if vm.upper() == "EMAIL":
            return AUTO_SWITCH, ("ACM cert with EMAIL validation: renewal needs someone to approve "
                                 "an email. Switch to DNS validation.")
        return AUTO_CLOUD, "ACM-issued with DNS validation: ACM renews it automatically."

    def aws_policy(policy):
        if not policy:
            return (PQC_LEGACY, "No ssl_policy set: Terraform/CLI default is "
                    "ELBSecurityPolicy-2016-08 (allows TLS 1.0, no PQC). Set "
                    "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09.")
        if "PQ" in policy.upper():
            return PQC_ON, f"{policy}: hybrid ML-KEM key exchange."
        if "2016-08" in policy or "TLS-1-0" in policy.upper() or "TLS-1-1" in policy.upper():
            return PQC_LEGACY, f"{policy} allows TLS 1.0/1.1 and has no PQC. Move to a PQ policy."
        return PQC_CAPABLE, (f"{policy} has no PQC. AWS PQ policies (names containing PQ, e.g. "
                             "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09) add hybrid ML-KEM.")

    for name, body, ln in _blocks(text, "aws_lb_listener"):
        proto = (_attr(body, "protocol") or "").upper()
        if proto not in ("HTTPS", "TLS"):
            continue
        ref = _attr(body, "certificate_arn")
        a, ad = acm_status(ref)
        p, pd = aws_policy(_attr(body, "ssl_policy"))
        m = re.search(r"aws_acm_certificate\.([\w-]+)", ref or "")
        cert_hosts = _hosts(acm.get(m.group(1), "")) if m else []
        out.append(Finding(rel, ln, "aws-alb/nlb", f"aws_lb_listener.{name}", "tls-endpoint",
                           "high" if a == AUTO_SWITCH or p == PQC_LEGACY else "low",
                           a, ad, p, pd, sorted(set(_hosts(body) + cert_hosts))))
    for name, body, ln in _blocks(text, "aws_cloudfront_distribution"):
        vc = re.search(r"viewer_certificate\s*\{([^}]*)\}", body, re.S)
        vcb = vc.group(1) if vc else ""
        if "iam_certificate_id" in vcb:
            a, ad = AUTO_SWITCH, "Uses an IAM server certificate (manual). Use an ACM cert in us-east-1."
        elif "acm_certificate_arn" in vcb:
            a, ad = acm_status(_attr(vcb, "acm_certificate_arn"))
        else:
            a, ad = AUTO_CLOUD, "Default CloudFront certificate (*.cloudfront.net)."
        mpv = _attr(vcb, "minimum_protocol_version") or "not set"
        p = PQC_LEGACY if re.search(r"TLSv1(_2016|\.1)?$|SSLv3", mpv) else PQC_UNKNOWN
        out.append(Finding(rel, ln, "aws-cloudfront", f"aws_cloudfront_distribution.{name}",
                           "tls-endpoint", "medium" if a == AUTO_SWITCH else "low", a, ad, p,
                           f"minimum_protocol_version = {mpv}; check AWS for CloudFront PQC support.",
                           _hosts(_attr(body, "aliases") or "")))
    for rtype in ("aws_api_gateway_domain_name", "aws_apigatewayv2_domain_name"):
        for name, body, ln in _blocks(text, rtype):
            ref = _attr(body, "certificate_arn") or _attr(body, "regional_certificate_arn")
            a, ad = acm_status(ref)
            out.append(Finding(rel, ln, "aws-apigw", f"{rtype}.{name}", "tls-endpoint",
                               "medium" if a == AUTO_SWITCH else "low", a, ad, PQC_UNKNOWN,
                               "Check API Gateway security policy options for PQC.",
                               _hosts(_attr(body, "domain_name"))))
    for name, body, ln in _blocks(text, "aws_iam_server_certificate"):
        out.append(Finding(rel, ln, "aws-iam-cert", f"aws_iam_server_certificate.{name}",
                           "cert-source", "high", AUTO_SWITCH,
                           "IAM server certificates are uploaded by hand and never renew. "
                           "Replace with an ACM certificate.", PQC_UNKNOWN, "", []))

    for name, body, ln in _blocks(text, "azurerm_application_gateway"):
        certs = re.findall(r"ssl_certificate\s*\{([^}]*)\}", body, re.S)
        kv = any("key_vault_secret_id" in c for c in certs)
        pfx = any(re.search(r"^\s*data\s*=", c, re.M) for c in certs)
        if kv:
            versioned = any(re.search(r"/secrets/[^/\"]+/[0-9a-f]{32}", c) for c in certs)
            a = AUTO_SWITCH if versioned else AUTO_CLOUD
            ad = ("Key Vault secret pinned to a version: App Gateway won't pick up renewals. "
                  "Use the versionless secret ID." if versioned else
                  "Key Vault reference: App Gateway picks up renewed versions. Make sure the "
                  "Key Vault certificate has an auto-renew lifetime_action.")
        elif pfx:
            a, ad = AUTO_SWITCH, ("PFX uploaded from a file: manual renewal. Store the cert in Key "
                                  "Vault (with auto-renew) and reference key_vault_secret_id.")
        else:
            a, ad = AUTO_INFO, "No ssl_certificate block found."
        pol = re.search(r"ssl_policy\s*\{([^}]*)\}", body, re.S)
        pn = _attr(pol.group(1), "policy_name") if pol else None
        mpv = _attr(pol.group(1), "min_protocol_version") if pol else None
        if not pol or (pn and "2015" in pn) or (mpv and re.search(r"TLSv1_[01]", mpv)):
            p, pd = PQC_LEGACY, f"SSL policy {pn or mpv or 'not set (older default)'} allows old TLS."
        else:
            p, pd = PQC_UNKNOWN, f"SSL policy {pn or mpv}; check Azure for PQC-capable policies."
        out.append(Finding(rel, ln, "azure-appgw", f"azurerm_application_gateway.{name}",
                           "tls-endpoint", "high" if a == AUTO_SWITCH else "low", a, ad, p, pd,
                           _hosts(body)))
    for name, body, ln in _blocks(text, "azurerm_app_service_certificate"):
        if "pfx_blob" in body:
            out.append(Finding(rel, ln, "azure-appservice", f"azurerm_app_service_certificate.{name}",
                               "cert-source", "high", AUTO_SWITCH,
                               "PFX uploaded to App Service: manual. Use "
                               "azurerm_app_service_managed_certificate or a Key Vault cert.",
                               PQC_UNKNOWN, "", []))
    for name, body, ln in _blocks(text, "azurerm_app_service_managed_certificate"):
        out.append(Finding(rel, ln, "azure-appservice", name, "cert-source", "info", AUTO_CLOUD,
                           "App Service managed certificate: Azure renews it.", PQC_UNKNOWN, "", []))
    for name, body, ln in _blocks(text, "azurerm_key_vault_certificate"):
        auto = re.search(r"action_type\s*=\s*\"AutoRenew\"", body)
        issuer = _attr(body, "name") or ""
        out.append(Finding(rel, ln, "azure-keyvault", f"azurerm_key_vault_certificate.{name}",
                           "cert-source", "info" if auto else "medium",
                           AUTO_CLOUD if auto else AUTO_SWITCH,
                           "Key Vault auto-renews it." if auto else
                           "No AutoRenew lifetime_action: add one (needs an integrated CA issuer).",
                           PQC_UNKNOWN, "", []))

    for name, body, ln in _blocks(text, "google_compute_managed_ssl_certificate"):
        out.append(Finding(rel, ln, "gcp-lb", f"google_compute_managed_ssl_certificate.{name}",
                           "cert-source", "info", AUTO_CLOUD, "Google-managed: renews automatically.",
                           PQC_UNKNOWN, "Check Google Cloud load balancer PQC support.",
                           _hosts(body)))
    for name, body, ln in _blocks(text, "google_compute_ssl_certificate"):
        out.append(Finding(rel, ln, "gcp-lb", f"google_compute_ssl_certificate.{name}",
                           "cert-source", "high", AUTO_SWITCH,
                           "Self-managed cert uploaded to the load balancer: manual. Use "
                           "google_compute_managed_ssl_certificate or Certificate Manager.",
                           PQC_UNKNOWN, "", _hosts(body)))
    for name, body, ln in _blocks(text, "google_certificate_manager_certificate"):
        managed = re.search(r"\bmanaged\s*\{", body)
        out.append(Finding(rel, ln, "gcp-certmgr", f"google_certificate_manager_certificate.{name}",
                           "cert-source", "info" if managed else "high",
                           AUTO_CLOUD if managed else AUTO_SWITCH,
                           "Google-managed: renews automatically." if managed else
                           "self_managed block: manual upload. Switch to a managed block.",
                           PQC_UNKNOWN, "", _hosts(body)))
    for name, body, ln in _blocks(text, "google_compute_ssl_policy"):
        mtv = _attr(body, "min_tls_version") or "TLS_1_0 (default)"
        out.append(Finding(rel, ln, "gcp-lb", f"google_compute_ssl_policy.{name}", "tls-endpoint",
                           "medium" if "1_0" in mtv or "1_1" in mtv else "low", AUTO_INFO, "",
                           PQC_LEGACY if ("1_0" in mtv or "1_1" in mtv) else PQC_UNKNOWN,
                           f"min_tls_version = {mtv}", []))

    for name, body, ln in _blocks(text, "tls_self_signed_cert"):
        out.append(Finding(rel, ln, "terraform-tls", f"tls_self_signed_cert.{name}", "cert-source",
                           "medium", AUTO_SWITCH,
                           "Self-signed cert generated in Terraform state (the private key is "
                           "stored in state). Issue from your enterprise CA or a managed service.",
                           PQC_UNKNOWN, "", _hosts(body)))
    for name, body, ln in _blocks(text, "tls_private_key"):
        alg = _attr(body, "algorithm") or "RSA"
        bits = _attr(body, "rsa_bits") or "2048"
        weak = alg.upper() == "RSA" and int(re.sub(r"\D", "", bits) or 2048) < 2048
        out.append(Finding(rel, ln, "terraform-tls", f"tls_private_key.{name}", "secret",
                           "high" if weak else "medium", AUTO_INFO,
                           "Private key generated into Terraform state: protect the state backend.",
                           PQC_LEGACY if weak else PQC_UNKNOWN,
                           f"{alg} {bits if alg.upper() == 'RSA' else ''}".strip(), []))
    return out


def _yaml_docs(text):
    return re.split(r"^---\s*$", text, flags=re.M)


def scan_k8s(rel, text):
    out = []
    for doc in _yaml_docs(text):
        kind = re.search(r"^kind:\s*(\S+)", doc, re.M)
        if not kind:
            continue
        kind = kind.group(1)
        name = (re.search(r"^\s{2}name:\s*(\S+)", doc, re.M) or re.search(r"name:\s*(\S+)", doc))
        name = name.group(1) if name else "?"
        ln = _line(text, text.find(doc)) if doc in text else 1
        if kind == "Certificate" and "cert-manager.io" in doc:
            issuer = re.search(r"issuerRef:\s*\n(?:\s+\S+:.*\n)*?\s+name:\s*(\S+)", doc)
            out.append(Finding(rel, ln, "k8s-cert-manager", f"Certificate/{name}", "cert-source",
                               "info", AUTO_TOOL,
                               f"cert-manager Certificate (issuer {issuer.group(1) if issuer else '?'}): "
                               "renewed automatically.", PQC_UNKNOWN,
                               "PQC depends on the ingress controller's TLS stack.",
                               _hosts(" ".join(re.findall(r"-\s*([\w.*-]+\.[a-z]{2,})", doc)))))
        elif kind in ("Issuer", "ClusterIssuer"):
            typ = next((t for t in ("acme", "ca", "vault", "venafi", "selfSigned")
                        if re.search(r"^\s{2,4}%s:" % t, doc, re.M)), "?")
            out.append(Finding(rel, ln, "k8s-cert-manager", f"{kind}/{name}", "cert-source", "info",
                               AUTO_TOOL, f"cert-manager {kind} of type {typ}.", PQC_UNKNOWN, "", []))
        elif kind == "Ingress":
            tls = re.search(r"^\s{2}tls:", doc, re.M)
            if not tls:
                continue
            hosts = re.findall(r"host:\s*([\w.*-]+)", doc) + re.findall(r"-\s*([\w.*-]+\.[a-z]{2,})\s*$", doc, re.M)
            cm = re.search(r"cert-manager\.io/(cluster-)?issuer", doc)
            klass = re.search(r"ingressClassName:\s*(\S+)|kubernetes\.io/ingress\.class:\s*\"?(\S+?)\"?$", doc, re.M)
            kl = (klass.group(1) or klass.group(2)) if klass else "default"
            if cm:
                a, ad = AUTO_TOOL, "cert-manager annotation: the TLS secret is issued and renewed automatically."
            else:
                a, ad = AUTO_ADD, ("TLS secret is created by hand. Add a cert-manager.io/cluster-issuer "
                                   "annotation (ACME, your enterprise CA via the CA/Venafi issuer) so "
                                   "cert-manager issues and renews it.")
            out.append(Finding(rel, ln, f"k8s-ingress ({kl})", f"Ingress/{name}", "tls-endpoint",
                               "low" if cm else "medium", a, ad, PQC_UNKNOWN,
                               f"Depends on the {kl} ingress controller image's TLS library "
                               "(ingress-nginx on OpenSSL 3.5+ offers X25519MLKEM768).",
                               sorted(set(h.lower() for h in hosts))))
        elif kind == "Secret" and "kubernetes.io/tls" in doc and re.search(r"tls\.(crt|key):\s*\S{40,}", doc):
            out.append(Finding(rel, ln, "k8s-secret", f"Secret/{name}", "secret", "critical",
                               AUTO_BAKED, "TLS certificate and key committed to the repo inside a "
                               "Secret manifest. Remove from git, rotate the key, and let cert-manager "
                               "or an external secrets store create it.", PQC_UNKNOWN, "", []))
    return out


def _server_blocks_nginx(text):
    for m in re.finditer(r"\bserver\s*\{", text):
        depth, i = 1, m.end()
        while i < len(text) and depth:
            depth += {"{": 1, "}": -1}.get(text[i], 0)
            i += 1
        yield text[m.end():i - 1], _line(text, m.start())


def scan_nginx(rel, text, stack=None):
    out = []
    glob_proto = re.search(r"^\s*ssl_protocols\s+([^;]+);", text, re.M)
    glob_curve = re.search(r"^\s*ssl_ecdh_curve\s+([^;]+);", text, re.M)
    for body, ln in _server_blocks_nginx(text):
        cert = re.search(r"ssl_certificate\s+([^;]+);", body)
        if not cert:
            continue
        names = re.search(r"server_name\s+([^;]+);", body)
        hosts = _hosts(names.group(1)) if names else []
        path = cert.group(1).strip()
        proto = re.search(r"ssl_protocols\s+([^;]+);", body) or glob_proto
        curve = re.search(r"ssl_ecdh_curve\s+([^;]+);", body) or glob_curve
        if "letsencrypt" in path or "acme" in path.lower():
            a, ad = AUTO_TOOL, f"Certificate path {path} is maintained by an ACME client (certbot)."
        else:
            a, ad = AUTO_MOVE, (f"nginx reads {path} from disk, so cloud certificate services "
                                "cannot renew it. Options: install an ACME client (certbot) or your "
                                "CLM agent on this host to renew and reload nginx; or put this site "
                                "behind a cloud load balancer with a managed cert and keep a "
                                "private-CA cert on the backend.")
        p, pd = _openssl_pqc((stack or {}).get("version") if (stack or {}).get("kind") == "openssl" else None,
                             curve.group(1) if curve else None)
        if proto:
            old, has13 = _proto_verdict(_protocols(proto.group(1), "nginx"))
            if old:
                p, pd = PQC_LEGACY, f"ssl_protocols still allows {', '.join(old)}. " + pd
            elif not has13:
                p = PQC_CAPABLE if p in (PQC_DEFAULT, PQC_CAPABLE) else p
                pd = "ssl_protocols has no TLSv1.3 (PQC key exchange needs it). " + pd
        out.append(Finding(rel, ln, "nginx", hosts[0] if hosts else path, "tls-endpoint",
                           "high" if a == AUTO_MOVE else "low", a, ad, p, pd, hosts))
    return out


def scan_apache(rel, text, stack=None):
    out = []
    for m in re.finditer(r"<VirtualHost[^>]*>(.*?)</VirtualHost>", text, re.S | re.I):
        body = m.group(1)
        cert = re.search(r"SSLCertificateFile\s+(\S+)", body, re.I)
        if not cert:
            continue
        ln = _line(text, m.start())
        names = re.findall(r"Server(?:Name|Alias)\s+([^\n]+)", body, re.I)
        hosts = _hosts(" ".join(names))
        path = cert.group(1)
        if "letsencrypt" in path:
            a, ad = AUTO_TOOL, f"{path} is maintained by an ACME client."
        elif re.search(r"^\s*MDomain|^\s*MDCertificateAuthority", text, re.M | re.I):
            a, ad = AUTO_TOOL, "mod_md (built-in ACME) manages the certificate."
        else:
            a, ad = AUTO_MOVE, (f"Apache reads {path} from disk. Enable mod_md (ACME) or install "
                                "your CLM agent, or front the site with a cloud load balancer "
                                "that has a managed cert.")
        proto = re.search(r"SSLProtocol\s+([^\n]+)", body, re.I) or re.search(r"SSLProtocol\s+([^\n]+)", text, re.I)
        groups = re.search(r"SSLOpenSSLConfCmd\s+(?:Groups|Curves)\s+(\S+)", body + text, re.I)
        p, pd = _openssl_pqc((stack or {}).get("version") if (stack or {}).get("kind") == "openssl" else None,
                             groups.group(1) if groups else None)
        if proto:
            old, has13 = _proto_verdict(_protocols(proto.group(1), "apache"))
            if old:
                p, pd = PQC_LEGACY, f"SSLProtocol still allows {', '.join(old)}. " + pd
            elif not has13:
                p = PQC_CAPABLE if p in (PQC_DEFAULT, PQC_CAPABLE) else p
                pd = "SSLProtocol has no TLSv1.3 (PQC key exchange needs it). " + pd
        out.append(Finding(rel, ln, "apache", hosts[0] if hosts else path, "tls-endpoint",
                           "high" if a == AUTO_MOVE else "low", a, ad, p, pd, hosts))
    return out


def scan_dockerfile(rel, text):
    out, stack = [], None
    for m in re.finditer(r"^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)", text, re.M | re.I):
        img = m.group(1)
        if img.lower() == "scratch":
            continue
        stack = image_stack(img)
        p, pd = stack_pqc(stack)
        out.append(Finding(rel, _line(text, m.start()), "container-image", img, "crypto-stack",
                           "medium" if p in (PQC_UPGRADE, PQC_LEGACY) else "info", AUTO_INFO,
                           "", p, pd, []))
    for m in re.finditer(r"^\s*(?:COPY|ADD)\s+(.+)$", text, re.M | re.I):
        if any(x in m.group(1).lower() for x in CERT_EXT):
            out.append(Finding(rel, _line(text, m.start()), "container-image", m.group(1).strip(),
                               "cert-source", "high", AUTO_BAKED,
                               "Certificate or key copied into the image: renewing means rebuilding "
                               "and redeploying. Mount it at runtime (secret store, cert-manager, "
                               "or a CLM-managed volume) or terminate TLS at a load balancer.",
                               PQC_UNKNOWN, "", []))
    m = re.search(r"openssl[=-](\d+\.\d+[\w.\-]*)", text)
    if m and stack:
        stack = {"kind": "openssl", "version": _ver(m.group(1)), "note": f"openssl {m.group(1)} pinned"}
    return out, stack


def scan_compose(rel, text):
    out = []
    for m in re.finditer(r"^\s*-\s*['\"]?([^:'\"]+\.(?:pem|crt|key|pfx))['\"]?:", text, re.M):
        out.append(Finding(rel, _line(text, m.start()), "docker-compose", m.group(1), "cert-source",
                           "medium", AUTO_ADD,
                           "Certificate mounted from a host file: whatever writes that file must "
                           "renew it (ACME client or CLM agent on the host).", PQC_UNKNOWN, "", []))
    for m in re.finditer(r"^\s*image:\s*['\"]?(\S+?)['\"]?\s*$", text, re.M):
        st = image_stack(m.group(1))
        p, pd = stack_pqc(st)
        out.append(Finding(rel, _line(text, m.start()), "container-image", m.group(1),
                           "crypto-stack", "medium" if p in (PQC_UPGRADE, PQC_LEGACY) else "info",
                           AUTO_INFO, "", p, pd, []))
    return out


def scan_ansible(rel, text):
    out = []
    if re.search(r"acme_certificate|certbot|geerlingguy\.certbot|community\.crypto\.acme", text):
        out.append(Finding(rel, 1, "ansible", "acme", "cert-source", "info", AUTO_TOOL,
                           "Playbook runs an ACME client: certs renew automatically.",
                           PQC_UNKNOWN, "", []))
    for m in re.finditer(r"src:\s*['\"]?([^\s'\"]+\.(?:pem|crt|key|pfx|p12))", text):
        out.append(Finding(rel, _line(text, m.start()), "ansible", m.group(1), "cert-source",
                           "medium", AUTO_ADD,
                           "Playbook copies a certificate file from the repo or control node: "
                           "renewal is manual. Have Ansible request it from your CLM/ACME instead, "
                           "or install the CLM agent.", PQC_UNKNOWN, "", []))
    return out


def scan_java(rel, text):
    out = []
    if rel.endswith("pom.xml"):
        m = re.search(r"<(?:maven\.compiler\.release|java\.version|release)>(\d+)<", text)
        if m:
            p, pd = stack_pqc({"kind": "java", "version": (int(m.group(1)),), "note": ""})
            out.append(Finding(rel, _line(text, m.start()), "java", f"Java {m.group(1)}",
                               "crypto-stack", "info", AUTO_INFO, "", p, pd, []))
    if re.search(r"server\.ssl\.key-store", text):
        ks = re.search(r"server\.ssl\.key-store\s*[=:]\s*(\S+)", text)
        out.append(Finding(rel, 1, "spring-boot", ks.group(1) if ks else "keystore", "tls-endpoint",
                           "medium", AUTO_ADD,
                           "App terminates TLS from a keystore file: renew via your CLM agent "
                           "(keystore push) or terminate TLS at a load balancer or ingress.",
                           PQC_UNKNOWN, "Java TLS gets hybrid PQC by default in JDK 27.", []))
    return out


def scan_go(rel, text):
    m = re.search(r"^go\s+(\d+\.\d+)", text, re.M)
    if not m:
        return []
    p, pd = stack_pqc({"kind": "go", "version": _ver(m.group(1)), "note": f"Go {m.group(1)}"})
    return [Finding(rel, _line(text, m.start()), "go", f"Go {m.group(1)}", "crypto-stack", "info",
                    AUTO_INFO, "", p, pd, [])]


def scan_go_source(rel, text):
    m = re.search(r"CurvePreferences\s*:\s*\[\]tls\.CurveID\{([^}]*)\}", text)
    if not m or "MLKEM" in m.group(1):
        return []
    return [Finding(rel, _line(text, m.start()), "go", "tls.Config", "crypto-stack", "medium",
                    AUTO_INFO, "", PQC_CAPABLE,
                    f"CurvePreferences ({m.group(1).strip()}) replaces Go's defaults and drops "
                    "X25519MLKEM768. Add tls.X25519MLKEM768 first or remove the override.", [])]


def scan_dotnet(rel, text):
    m = re.search(r"<TargetFramework>net(\d+)\.", text)
    if not m:
        return []
    p, pd = stack_pqc({"kind": "dotnet", "version": (int(m.group(1)),), "note": f".NET {m.group(1)}"})
    return [Finding(rel, _line(text, m.start()), "dotnet", f".NET {m.group(1)}", "crypto-stack",
                    "info", AUTO_INFO, "", p, pd, [])]


def scan_cert_file(rel, path):
    """A certificate or key committed to the repo. Never prints key material."""
    try:
        with open(path, "rb") as fh:
            data = fh.read(200_000)
    except OSError:
        return []
    out = []
    if b"PRIVATE KEY-----" in data:
        out.append(Finding(rel, 1, "repo-file", os.path.basename(rel), "secret", "critical",
                           AUTO_BAKED, "Private key committed to the repository. Remove it from "
                           "git history, rotate the key and reissue the cert.", PQC_UNKNOWN, "", []))
    if b"BEGIN CERTIFICATE" in data:
        try:
            from cryptography import x509
            from cryptography.hazmat.primitives.asymmetric import ec, rsa
            c = x509.load_pem_x509_certificate(
                re.search(rb"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", data, re.S).group(0))
            k = c.public_key()
            alg = (f"RSA-{k.key_size}" if isinstance(k, rsa.RSAPublicKey) else
                   f"EC-{k.curve.name}" if isinstance(k, ec.EllipticCurvePublicKey) else type(k).__name__)
            try:
                cn = c.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value
            except IndexError:
                cn = ""
            try:
                sans = c.extensions.get_extension_for_class(
                    x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
            except Exception:
                sans = []
            detail = (f"{alg}, expires {c.not_valid_after_utc.date()}, issuer "
                      f"{c.issuer.rfc4514_string()[:60]}")
            out.append(Finding(rel, 1, "repo-file", cn or os.path.basename(rel), "cert-source", "high",
                               AUTO_BAKED, "Certificate stored in the repo: it is renewed by editing "
                               "git. Move issuance to your CLM/ACME and deliver it at deploy time. " + detail,
                               PQC_UNKNOWN, "Classical certificate (RSA/ECDSA): deprecated after 2030 "
                               "under NIST IR 8547.", sorted({h.lower() for h in [cn, *sans] if h})))
        except Exception:
            pass
    return out


# --------------------------------------------------------------------------

def _kind(rel):
    low = rel.lower()
    base = os.path.basename(low)
    if low.endswith(".tf"):
        return "terraform"
    if base == "dockerfile" or base.startswith("dockerfile.") or base.endswith(".dockerfile"):
        return "dockerfile"
    if base in ("docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"):
        return "compose"
    if low.endswith((".conf",)) and ("nginx" in low or "sites-" in low or "conf.d" in low):
        return "nginx"
    if low.endswith((".conf",)) and any(x in low for x in ("apache", "httpd", "ssl.conf", "vhost")):
        return "apache"
    if low.endswith((".yml", ".yaml")):
        return "yaml"
    if base == "pom.xml" or base.endswith((".properties",)) or base.startswith("application") and base.endswith((".yml", ".yaml")):
        return "java"
    if base == "go.mod":
        return "gomod"
    if low.endswith(".go"):
        return "gosrc"
    if low.endswith(".csproj"):
        return "dotnet"
    if low.endswith(CERT_EXT):
        return "certfile"
    if low.endswith(".conf"):
        return "conf"
    return None


def scan_path(root):
    """Scan a directory tree. Returns (findings, stats)."""
    root = os.path.abspath(root)
    findings, files = [], 0
    dir_stack = {}  # directory -> crypto stack from its Dockerfile
    paths = []
    for dp, dns, fns in os.walk(root):
        dns[:] = [d for d in dns if d not in SKIP_DIRS]
        for fn in fns:
            paths.append(os.path.join(dp, fn))
    # Dockerfiles first so configs next to them inherit the image's crypto stack
    paths.sort(key=lambda p: (_kind(os.path.relpath(p, root)) != "dockerfile", p))
    for p in paths:
        rel = os.path.relpath(p, root)
        kind = _kind(rel)
        if not kind:
            continue
        if kind == "certfile":
            files += 1
            findings += scan_cert_file(rel, p)
            continue
        try:
            with open(p, encoding="utf-8", errors="replace") as fh:
                text = fh.read(2_000_000)
        except OSError:
            continue
        files += 1
        d = os.path.dirname(p)
        stack = dir_stack.get(d) or dir_stack.get(os.path.dirname(d))
        if kind == "terraform":
            findings += scan_terraform(rel, text)
        elif kind == "dockerfile":
            f, st = scan_dockerfile(rel, text)
            findings += f
            if st:
                dir_stack[d] = st
        elif kind == "compose":
            findings += scan_compose(rel, text)
        elif kind == "nginx" or (kind == "conf" and re.search(r"\bssl_certificate\b", text)):
            findings += scan_nginx(rel, text, stack)
        elif kind == "apache" or (kind == "conf" and re.search(r"SSLCertificateFile", text, re.I)):
            findings += scan_apache(rel, text, stack)
        elif kind == "yaml":
            if re.search(r"^apiVersion:", text, re.M):
                findings += scan_k8s(rel, text)
            elif re.search(r"^\s*-?\s*(hosts|tasks|name):", text, re.M):
                findings += scan_ansible(rel, text)
            if "server.ssl" in text:
                findings += scan_java(rel, text)
        elif kind == "java":
            findings += scan_java(rel, text)
        elif kind == "gomod":
            findings += scan_go(rel, text)
        elif kind == "gosrc":
            findings += scan_go_source(rel, text)
        elif kind == "dotnet":
            findings += scan_dotnet(rel, text)
    findings.sort(key=lambda f: (SEV[f.severity], f.file, f.line))
    return findings, {"root": root, "files_scanned": files, "findings": len(findings)}


def summarize(findings):
    from collections import Counter
    tls = [f for f in findings if f.category in ("tls-endpoint", "cert-source", "secret")]
    return {
        "findings": len(findings),
        "by_severity": dict(Counter(f.severity for f in findings).most_common()),
        "automation": dict(Counter(f.automation for f in tls if f.automation != AUTO_INFO).most_common()),
        "pqc": dict(Counter(f.pqc for f in findings if f.pqc != PQC_UNKNOWN).most_common()),
        "by_platform": dict(Counter(f.platform for f in findings).most_common()),
    }


def join_endpoints(findings, endpoints):
    """Link findings to Tenable endpoints by hostname (cert CN, SANs, asset name)."""
    def match(h, names):
        h = h.lower()
        for n in names:
            n = (n or "").lower()
            if not n:
                continue
            if h == n or (h.startswith("*.") and n.endswith(h[1:])) or \
                    (n.startswith("*.") and h.endswith(n[1:])):
                return True
        return False
    links = []
    for f in findings:
        for e in endpoints:
            names = [e.get("asset"), e.get("subject_cn"), *(e.get("sans") or [])]
            if any(match(h, names) for h in f.hostnames):
                links.append((f, e))
    return links
