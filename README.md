# PKI Readiness Agent

A read-only agent that uses **Tenable One** scan data to answer two questions
for a certificate lifecycle management (CLM) owner:

1. **Where do we need to automate certificate renewal** before public TLS
   validity drops to 100 days (15 Mar 2027) and 47 days (15 Mar 2029)?
2. **Which platforms are ready for post-quantum cryptography (PQC)**, and
   which need upgrading before RSA/ECC are deprecated after 2030 (NIST IR 8547)?

It pulls certificate, cipher and OpenSSL findings from the Tenable One
Inventory API, scores every TLS endpoint, and lets you query the result with
Claude in plain English, or print a report with no LLM at all.

## How it works

```
Tenable One Inventory API (read-only search)
   ├─ 10863   SSL Certificate Information   → cert, issuer, key, validity (PEM parsed)
   ├─ 277653  Services USING PQC ciphers    → PQC key exchange per port
   ├─ 277650  Services NOT using PQC        → scanned, no PQC
   ├─ 56984   TLS versions supported
   └─ OpenSSL detection (168149, 168007, 50845, 57323)
            │
            ▼
   analysis.py — one row per asset+port, four signals + one bucket
            │
            ▼
   agent.py — Claude tool-use loop (5 read-only tools)
```

### Signals per endpoint

| Signal | Values | How it's decided |
| --- | --- | --- |
| **CA type** | public / private / vendor-default / self-signed | Issuer matched against public CA list, AD CS naming (`host-CA`), vendor/device CA list |
| **Automation** | likely automated / renewed, method unknown / likely manual / not managed by your PKI | ACME issuer or validity ≤ 100 days → automated; cert replaced since Tenable first saw the port → renewed; otherwise manual |
| **Platform** | PQC key exchange offered / OpenSSL 3.5+ / 3.0–3.4 / < 3.0 / unknown | PQC seen on the port wins; else the newest OpenSSL on the host |
| **Problems** | expired (confirmed / after last scan), RSA < 2048, SHA-1/MD5 | From the parsed certificate and scan dates |

### Buckets (what to do next)

| Bucket | Meaning |
| --- | --- |
| `FIX_NOW` | RSA < 2048, SHA-1/MD5 signature, or a CA-issued cert confirmed expired |
| `UNMANAGED` | Self-signed or vendor default cert. Bring under your PKI first |
| `UPGRADE_PLATFORM` | OpenSSL < 3.0. Upgrade before automation tooling or PQC |
| `AUTOMATE_RENEWAL` | Issued by your PKI or a public CA, renewal looks manual |
| `AUTOMATED_NEEDS_PQC` | Automated, but no evidence the stack supports PQC |
| `READY` | Automated and PQC offered or supported |

### Risk levels and horizons (`priority.py`)

Rules run top-down; the first match sets the level.

| Level | Rule |
| --- | --- |
| P1 Critical | Weak cert crypto (RSA < 2048, SHA-1/MD5); CA-issued cert expired; SSLv2/v3 offered; manual renewal expiring ≤ 30 days |
| P2 High | Manual renewal expiring ≤ 90 days or validity > 100 days; unmanaged cert expired on a live port; no TLS 1.2/1.3 |
| P3 Medium | Other manual renewals; unmanaged certs; expired after last scan; legacy OpenSSL |
| P4 Low | Not seen in 90+ days; automated, PQC planning only |

| Horizon | Meaning |
| --- | --- |
| Quick win | Cert or config change on a modern platform: reissue, enroll in CLM/ACME, enable PQC |
| Long term | Needs a platform, firmware or library upgrade |
| Verify first | Stale data, or expiry after the last scan: rescan first |

### Limits, stated plainly

- **Automation is inferred**, not known. Tenable sees the certificate, not how
  it got there. Confirm against your CLM (Venafi, etc.).
- **PQC plugins report key exchange only** (e.g. `X25519MLKEM768`). They don't
  show whether the application can install a certificate with a PQC signature
  (ML-DSA). OpenSSL 3.5+ on the host suggests it could, but that library may
  not be the one serving the port.
- **Expiry** is split into "confirmed at last scan" and "after last scan";
  the second needs a rescan to confirm.
- Results are only as current as your scans.

## Setup

Python 3.9+.

```bash
pip install -r requirements.txt
export TENABLE_ACCESS_KEY=...     # read-only user recommended
export TENABLE_SECRET_KEY=...
export ANTHROPIC_API_KEY=...      # only for ask/chat
# optional: TENABLE_BASE_URL, ANTHROPIC_MODEL (default claude-sonnet-5-5)
```

Keys are read from environment variables only. Nothing writes them to disk.

**Tenable permissions:** Basic role, or a custom role with only
`EXPOSURE_MANAGEMENT.INVENTORY.INVENTORY.READ`.

## Usage

```bash
# Report without an LLM (also exports every endpoint to CSV)
python3 -m pki_agent report --csv endpoints.csv

# Prioritized workbook: Summary, Quick-win plan, Priorities, Quick wins, Long term, Method
python3 -m pki_agent export priorities.xlsx

# One question
python3 -m pki_agent ask "Which manually renewed certs expire first?" -v

# Interactive
python3 -m pki_agent chat
```

Example questions:

- "Give me the readiness summary and what to do first."
- "Which CAs issue our certs, and which look automated?"
- "How many CA-issued certs would break a 100-day max validity policy?"
- "Show endpoints that already offer PQC key exchange."
- "Everything about cisco-ise.labnet.local port 8443."

The first question takes about a minute while it loads findings. Later
questions in the same session reuse the data.

### Infra code scan (`scan-code`)

Point the agent at an infrastructure repo or folder to find **where
certificate renewal can be automated with what you have, and what has to
change** — plus **which applications can do quantum-safe TLS**. It reads files
only (nothing is executed or fetched) and does not need Tenable keys.

```bash
python3 -m pki_agent scan-code ./infra-repo                       # summary + top findings
python3 -m pki_agent scan-code ./infra-repo --csv infra.csv --xlsx infra.xlsx
python3 -m pki_agent scan-code ./infra-repo --with-tenable        # link to Tenable endpoints by hostname
python3 -m pki_agent export priorities.xlsx --code ./infra-repo   # adds an "Infra code" tab
python3 -m pki_agent chat --code ./infra-repo                     # agent can answer from it
```

Cloud certificate services (AWS ACM, Azure Key Vault / App Service managed
certs, Google-managed certs) only renew certificates attached to
**cloud-managed resources** — load balancers, CDN, API gateways, PaaS. A VM,
container or appliance that terminates TLS itself needs an ACME client, a CLM
agent or cert-manager, or has to move behind a cloud-managed endpoint. The
scanner sorts every TLS termination point and certificate source into:

| Automation status | Meaning |
| --- | --- |
| Automated (cloud-managed cert) | ACM-issued (DNS validation or Private CA), Key Vault versionless reference with auto-renew, Google-managed |
| Automated (ACME / cert-manager / CLM) | cert-manager Certificate or annotated Ingress, certbot / Let's Encrypt paths, Apache mod_md, Ansible ACME |
| Automatable: switch to a managed cert | On a cloud resource, but the cert is imported/uploaded (imported ACM, IAM server cert, App Gateway PFX, GCP self-managed, ACM with email validation, pinned Key Vault version) |
| Automatable: add ACME / cert-manager / CLM agent | Ingress without cert-manager, host-mounted cert files, Ansible copying cert files, Java keystores |
| Needs infra change: self-hosted TLS | nginx/Apache reading cert files on a VM or container: add an ACME client or CLM agent, or front it with a cloud load balancer |
| Needs infra change: cert baked into image or repo | Certs or keys copied into images, committed to git, or inline in Kubernetes Secrets |

| Quantum-safe status | How it's decided |
| --- | --- |
| Quantum-safe key exchange configured | AWS ELB policy with `PQ` in its name, or `X25519MLKEM768` in nginx/Apache groups |
| Likely on by default | OpenSSL 3.5+ base image (e.g. Debian 13, Alpine 3.22+), Go 1.24+, JDK 27+, .NET 10+ (follows OS crypto) |
| Capable, but blocked by config | Stack supports ML-KEM but an explicit group / `CurvePreferences` list leaves it out, or TLS 1.3 is off |
| Needs upgrade | OpenSSL 3.0-3.4 (Debian 12, Ubuntu 22.04/24.04, RHEL 9), Go < 1.24, JDK < 27, .NET < 10 |
| Legacy | TLS 1.0/1.1 or SSL enabled, ELBSecurityPolicy-2016-08 (the Terraform/CLI default), old App Gateway / GCP policies, OpenSSL 1.x |

Detected sources: Terraform (AWS ALB/NLB, CloudFront, API Gateway, IAM certs,
ACM; Azure App Gateway, App Service, Key Vault; GCP load balancer certs, SSL
policies, Certificate Manager; `tls_*` resources), Kubernetes and Helm YAML
(Ingress, cert-manager, TLS Secrets), nginx and Apache configs, Dockerfiles
and docker-compose, Ansible, `go.mod` and Go `tls.Config`, `pom.xml` and
Spring `server.ssl.*`, `.csproj`, and committed certificate/key files (key
contents are never printed).

**Limits:** detection is pattern-based (no full HCL/YAML evaluation, no
module or variable resolution). Version-to-OpenSSL mappings in
`infra_scan.RULES` are release defaults; confirm with `openssl version` in the
image. Quantum-safe status covers TLS key exchange (ML-KEM); PQC *certificates*
(ML-DSA) also need a CA and clients that support them.

A sample infrastructure repo for testing is in `tests/fixtures/sample_infra`
(no real systems or keys). Run the tests with
`python3 -m unittest discover -s tests`.

### Agent tools

| Tool | Purpose |
| --- | --- |
| `readiness_summary` | Counts by bucket, automation, platform, CA type, key, expiry |
| `list_endpoints` | Filter by bucket, automation, CA type, platform, expiry, issuer, asset |
| `endpoint_detail` | Full record for one asset/port |
| `issuer_summary` | Certificates by CA with automation breakdown |
| `policy_impact` | CA-issued certs over a max-validity limit |
| `infra_summary` | Infra-code scan counts (with `--code`) |
| `list_infra_findings` | Infra-code findings with what to change and linked Tenable endpoints (with `--code`) |

## Outputs

| Command | Output |
| --- | --- |
| `report` | Readiness summary printed to the terminal; optional CSV of every endpoint (`--csv`) |
| `export` | `.xlsx` workbook: Summary (live counts), Quick-win plan (each fix type with live endpoint counts, how-to steps, verification and effort), Priorities (every endpoint with risk level, horizon, why and recommended action), Quick wins, Long term, Method (the rules) |
| `scan-code` | Infra-code findings printed, plus optional CSV / `.xlsx`; `export --code` adds an Infra code tab |
| `ask` / `chat` | Plain-English answers from Claude, built only from the read-only tools |

## Data flows (outbound calls)

| Destination | When | What is sent | What comes back |
| --- | --- | --- | --- |
| Tenable One API (`TENABLE_BASE_URL`, default `https://cloud.tenable.com`), `POST /api/v1/t1/inventory/findings/search` and `/assets/search` only | Every command | Your Tenable API keys (header) and search filters for the plugin IDs above | Findings, including hostnames, IPs, ports and certificate details |
| Anthropic API (`https://api.anthropic.com`) | `ask` and `chat` only | Your question, the system prompt, and tool results: endpoint records that include hostnames, IPs, issuers, certificate CNs/SANs and scan dates, plus infra-code findings when started with `--code` | Claude's tool calls and answer |

`report`, `export` and `scan-code` make no call to Anthropic; `scan-code` calls Tenable only with `--with-tenable`. With `--code`, `ask` and `chat` also send infra-code findings (file paths, hostnames, resource names) to Anthropic. Nothing else leaves your
machine: no telemetry, no other hosts. Review your organization's policy on
sending asset data to a third-party LLM before using `ask` or `chat`.

## Safety

- **Read-only.** The client only calls the Inventory *search* endpoints and
  refuses any other path.
- **No keys in files.** Environment variables only.
- Output can include hostnames and IPs. Treat CSV and `.xlsx` exports
  accordingly (both are in `.gitignore`).

## Ideas for next steps

- Resolve Terraform modules and variables so findings in modules map to the calling stack.

- Compare against your CLM inventory (e.g. Venafi) to flag certs Tenable sees
  that your CLM doesn't manage.
- Track bucket counts over time to show automation progress.
- Add SSH and cloud (Tenable Cloud Exposure) PQC posture.

## License

MIT. See [LICENSE](LICENSE).
