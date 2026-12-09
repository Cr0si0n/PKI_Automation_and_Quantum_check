"""Claude tool-use agent over the PKI readiness data.

Keys: TENABLE_ACCESS_KEY, TENABLE_SECRET_KEY, ANTHROPIC_API_KEY (environment only).
Model: ANTHROPIC_MODEL (default claude-sonnet-5-5).
"""
import json
import os

from . import analysis as A
from . import priority as P
from .tenable_client import TenableClient

MODEL = os.environ.get("ANTHROPIC_MODEL", "claude-sonnet-5-5")

SYSTEM = f"""You are a PKI readiness analyst. You help a certificate lifecycle
management owner decide where to automate certificate renewal and where to
prepare for post-quantum cryptography (PQC), using Tenable scan data.

Context you can rely on:
- Public TLS certificate validity is capped by the CA/Browser Forum schedule
  (ballot SC-081v3): 200 days from 15 Mar 2026, 100 days from 15 Mar 2027,
  47 days from 15 Mar 2029. Private-CA certs are not bound by it.
- NIST IR 8547 (final, Oct 2026): quantum-vulnerable public-key algorithms
  (RSA, ECDSA, ECDH...) are deprecated after 2030 and disallowed after 2035.
- Tenable plugin 277653/277650 report whether a TLS/SSH port OFFERS PQC key
  exchange (e.g. X25519MLKEM768). That is key exchange only; it says nothing
  about whether the application can install a certificate with a PQC
  signature (ML-DSA).

How the data is built (explain this when it matters, don't overstate it):
- One endpoint = one asset + port presenting a certificate (plugin 10863).
- automation is INFERRED: ACME issuer or validity <= 100 days => likely
  automated; cert replaced since first seen => renewed; otherwise likely manual.
- platform: PQC key exchange seen on the port beats everything; otherwise the
  newest OpenSSL found ANYWHERE on the host (3.5+ ships ML-KEM/ML-DSA), which
  may not be the library that serves that port.
- Buckets: {json.dumps(A.BUCKET_HELP, indent=1)}
- Risk levels and horizons (quick win / long term / verify first):
  {json.dumps(P.RULES, indent=1)}

Infra code (only when the agent was started with --code): list_infra_findings
shows where TLS is terminated or certs are sourced in Terraform, Kubernetes,
nginx/Apache, Dockerfiles, Ansible and app configs. Cloud certificate services
(ACM, Key Vault, Google-managed) only renew certs on cloud-managed resources
(load balancers, CDN, API gateways, PaaS); a VM or container that terminates
TLS itself needs an ACME client, CLM agent or cert-manager, or must move behind
a cloud-managed endpoint. Quantum-safe status is inferred from TLS policies,
configured groups and library/runtime versions: say so.

Rules:
- Read-only. You can't change anything in Tenable and shouldn't suggest you did.
- Use the tools for every number. Never invent counts, hosts or dates.
- Lead with the answer, then a compact table, then 2-3 concrete next steps.
- Say when a conclusion rests on an inference or on stale scan data.
"""

TOOLS = [
    {"name": "readiness_summary",
     "description": "Overall counts: endpoints per bucket, automation, platform, CA type, key types, expiry, and data coverage. Call this first.",
     "input_schema": {"type": "object", "properties": {}}},
    {"name": "list_endpoints",
     "description": "List certificate endpoints with optional filters. Returns matched count and up to `limit` rows.",
     "input_schema": {"type": "object", "properties": {
         "bucket": {"type": "string", "enum": A.BUCKET_ORDER},
         "automation": {"type": "string", "enum": [A.AUTO_LIKELY, A.AUTO_RENEWED, A.AUTO_MANUAL, A.AUTO_NA]},
         "ca_type": {"type": "string", "enum": ["public", "private", "vendor-default", "self-signed"]},
         "platform": {"type": "string", "enum": [A.PLAT_PQC_SEEN, A.PLAT_PQC_LIB, A.PLAT_MODERN,
                                                  A.PLAT_LEGACY, A.PLAT_NO_PQC, A.PLAT_UNKNOWN]},
         "expiring_within_days": {"type": "integer", "description": "days_left <= N (negative = already expired)"},
         "issuer_contains": {"type": "string"},
         "asset_contains": {"type": "string", "description": "match asset name, IP or cert CN"},
         "risk_level": {"type": "string", "enum": [P.P1, P.P2, P.P3, P.P4]},
         "horizon": {"type": "string", "enum": [P.QUICK, P.LONG, P.VERIFY]},
         "sort": {"type": "string", "enum": ["priority_rank", "days_left", "validity_days", "asset", "days_since_seen"]},
         "limit": {"type": "integer", "minimum": 1, "maximum": 200}}}},
    {"name": "endpoint_detail",
     "description": "Full detail for one asset (name, IP or cert CN), optionally one port: cert, issuer, SANs, PQC ciphers, TLS versions, OpenSSL, reasons.",
     "input_schema": {"type": "object", "properties": {
         "asset": {"type": "string"}, "port": {"type": "integer"}}, "required": ["asset"]}},
    {"name": "issuer_summary",
     "description": "Certificates grouped by issuing CA with automation breakdown. Good for spotting unmanaged or shadow CAs.",
     "input_schema": {"type": "object", "properties": {"top": {"type": "integer"}}}},
    {"name": "infra_summary",
     "description": "Summary of the infrastructure-code scan (only when started with --code): certificate automation status and quantum-safe status counts, by platform.",
     "input_schema": {"type": "object", "properties": {}}},
    {"name": "list_infra_findings",
     "description": "Infra-code findings: where TLS is terminated or certs are sourced, how renewal is (or could be) automated, what to change, and quantum-safe support. Filters are case-insensitive substrings. Each finding lists linked Tenable endpoints.",
     "input_schema": {"type": "object", "properties": {
         "automation": {"type": "string", "description": "e.g. 'Needs infra change', 'Automatable', 'Automated'"},
         "pqc": {"type": "string", "description": "e.g. 'Needs upgrade', 'Legacy', 'blocked', 'configured'"},
         "platform": {"type": "string", "description": "e.g. aws, azure, gcp, k8s, nginx, apache, container"},
         "severity": {"type": "string", "enum": ["critical", "high", "medium", "low", "info"]},
         "limit": {"type": "integer", "minimum": 1, "maximum": 200}}}},
    {"name": "policy_impact",
     "description": "CA-issued certificates whose validity exceeds a max-validity policy (default 100 days), by CA type and automation.",
     "input_schema": {"type": "object", "properties": {"max_validity_days": {"type": "integer"}}}},
]


class Agent:
    def __init__(self, tenable=None, verbose=False, code_dir=None):
        import anthropic  # imported here so `report` works without the SDK
        if not os.environ.get("ANTHROPIC_API_KEY"):
            raise RuntimeError("Set ANTHROPIC_API_KEY in the environment.")
        self.claude = anthropic.Anthropic()
        self.tenable = tenable or TenableClient()
        self.verbose = verbose
        self._data = None
        self.code_dir = code_dir
        self._infra = None
        self.messages = []

    def infra(self):
        if self._infra is None:
            if not self.code_dir:
                return None
            from .infra_scan import scan_path, join_endpoints
            findings, stats = scan_path(self.code_dir)
            links = join_endpoints(findings, self.data()[0])
            self._infra = (findings, stats, links)
        return self._infra

    def data(self):
        if self._data is None:
            print("  (loading certificate and PQC findings from Tenable, ~1 min)")
            self._data = A.build(self.tenable)
            P.apply(self._data[0])
        return self._data

    def run_tool(self, name, args):
        eps, meta = self.data()
        if name == "readiness_summary":
            return A.summary(eps, meta)
        if name == "list_endpoints":
            return A.list_endpoints(eps, **args)
        if name == "endpoint_detail":
            return A.endpoint_detail(eps, **args)
        if name == "issuer_summary":
            return A.issuer_summary(eps, **args)
        if name == "policy_impact":
            return A.policy_impact(eps, **args)
        if name in ("infra_summary", "list_infra_findings"):
            inf = self.infra()
            if inf is None:
                return {"error": "No infra code loaded. Start the agent with --code PATH."}
            from .infra_scan import summarize
            findings, stats, links = inf
            if name == "infra_summary":
                return {"stats": stats, **summarize(findings),
                        "linked_to_tenable": len({id(f) for f, _ in links})}
            rows = findings
            for k in ("automation", "pqc", "platform", "severity"):
                if args.get(k):
                    rows = [f for f in rows if args[k].lower() in getattr(f, k).lower()]
            lim = args.get("limit", 25)
            linked = {}
            for f, e in links:
                linked.setdefault(id(f), []).append(f"{e['asset']}:{e['port']}")
            return {"matched": len(rows),
                    "findings": [{**f.row(), "tenable_endpoints": linked.get(id(f), [])}
                                 for f in rows[:lim]]}
        return {"error": f"unknown tool {name}"}

    def ask(self, question, max_turns=12):
        self.messages.append({"role": "user", "content": question})
        for _ in range(max_turns):
            resp = self.claude.messages.create(
                model=MODEL, max_tokens=4000, system=SYSTEM,
                tools=TOOLS, messages=self.messages)
            self.messages.append({"role": "assistant", "content": resp.content})
            if resp.stop_reason != "tool_use":
                return "".join(b.text for b in resp.content if b.type == "text")
            results = []
            for b in resp.content:
                if b.type != "tool_use":
                    continue
                if self.verbose:
                    print(f"  -> {b.name}({json.dumps(b.input)})")
                try:
                    out = self.run_tool(b.name, b.input)
                except Exception as e:  # surface tool errors to the model
                    out = {"error": str(e)}
                results.append({"type": "tool_result", "tool_use_id": b.id,
                                "content": json.dumps(out, default=str)[:60000]})
            self.messages.append({"role": "user", "content": results})
        return "(stopped: too many tool calls)"
