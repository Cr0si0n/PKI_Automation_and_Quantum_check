"""How-to playbook for each quick-win action.

`match` is a phrase that appears in an endpoint's recommended_action (see
priority.py); the workbook counts endpoints with COUNTIF on that phrase, so the
counts stay live if rows are edited. Steps are vendor-neutral starting points:
adapt them to your CLM and change process.
"""

PLAYBOOK = [
    {
        "title": "Replace weak certificates (SHA-1/MD5 signature or RSA < 2048)",
        "match": ["Replace cert: RSA 2048+"],
        "why": "SHA-1/MD5 signatures and RSA keys under 2048 bits are broken or deprecated; "
               "modern clients reject them and they fail most audits.",
        "steps": [
            "Generate a new key and CSR: RSA 3072 (2048 minimum) or ECDSA P-256, with the hostname "
            "in the SAN. Example: openssl req -new -newkey rsa:3072 -nodes -keyout host.key "
            "-out host.csr -subj \"/CN=host.example.com\" -addext \"subjectAltName=DNS:host.example.com\"",
            "Request the cert through your CLM (Venafi, DigiCert, Sectigo) from the enterprise CA "
            "with a SHA-256 or stronger signature.",
            "Install the cert and full chain on the service, then reload or restart it.",
            "If the device cannot generate a 2048-bit key or SHA-256 CSR (old firmware), move it to "
            "the Long term list for a firmware upgrade.",
        ],
        "verify": "openssl s_client -connect host:port -servername host </dev/null | openssl x509 "
                  "-noout -text, then check Signature Algorithm and Public-Key size. Rescan: plugins "
                  "35291 (weak hash) and 69551 (RSA < 2048) should clear.",
        "effort": "About 30-60 minutes per endpoint; batch by platform type.",
    },
    {
        "title": "Replace expired certificates",
        "match": ["Replace expired cert"],
        "why": "Confirmed expired at the last scan: clients fail or users learn to click through "
               "warnings.",
        "steps": [
            "Confirm with the service owner that the service is still needed; decommission it if not.",
            "Renew or reissue through your CLM with the same SANs, RSA 2048+ or P-256, SHA-256.",
            "Install the cert and chain, then reload the service.",
            "Register it in your CLM with renewal alerts or automation so it does not expire again.",
        ],
        "verify": "openssl s_client -connect host:port </dev/null | openssl x509 -noout -dates. "
                  "Rescan: plugin 15901 (SSL Certificate Expiry) should clear.",
        "effort": "About 15-30 minutes per endpoint once the owner is known.",
    },
    {
        "title": "Turn on hybrid post-quantum key exchange (OpenSSL 3.5+ already on host)",
        "match": ["Enable hybrid PQC"],
        "why": "Protects traffic against harvest-now, decrypt-later. The library already supports "
               "ML-KEM, so this is a configuration change, not an upgrade.",
        "steps": [
            "Confirm the service really uses OpenSSL 3.5+: Tenable found it somewhere on the host, "
            "which may not be the library serving this port. Check with: ldd /path/to/service-binary | "
            "grep -E 'ssl|crypto', and openssl version.",
            "Make sure TLS 1.3 is enabled: hybrid key exchange only works over TLS 1.3.",
            "Put X25519MLKEM768 first in the server's key-exchange groups and keep classical groups "
            "after it for older clients. nginx: ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1; "
            "Apache httpd: SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:prime256v1",
            "OpenSSL 3.5's default group list already prefers X25519MLKEM768, so if the port does not "
            "offer it, look for an explicit curve or group setting that overrides the default.",
            "Reload the service and test with a PQC-capable client.",
        ],
        "verify": "From an OpenSSL 3.5 client: openssl s_client -connect host:port -groups "
                  "X25519MLKEM768 </dev/null, and look for 'Negotiated TLS1.3 group: X25519MLKEM768'. "
                  "Rescan: plugin 277653 should list the port.",
        "effort": "One config line and a reload; test first where clients sit behind older "
                  "middleboxes.",
    },
    {
        "title": "Turn off SSL, TLS 1.0 and TLS 1.1",
        "match": ["Disable TLS 1.0/1.1", "Disable SSL/TLS 1.0-1.1"],
        "why": "Old protocols have known weaknesses and block crypto-agility; PCI DSS and most "
               "baselines require TLS 1.2+.",
        "steps": [
            "Check whether any clients still use TLS 1.0/1.1 (server or load-balancer logs) and "
            "tell their owners.",
            "nginx: ssl_protocols TLSv1.2 TLSv1.3;  Apache httpd: SSLProtocol -all +TLSv1.2 +TLSv1.3",
            "Windows/IIS/RDP: disable TLS 1.0/1.1 server-side under HKLM\\SYSTEM\\CurrentControlSet\\"
            "Control\\SecurityProviders\\SCHANNEL\\Protocols (Enabled=0) through Group Policy, then "
            "reboot in a change window.",
            "Appliances: use the vendor's TLS settings page.",
        ],
        "verify": "openssl s_client -tls1_1 -connect host:port should fail; nmap --script "
                  "ssl-enum-ciphers -p port host. Rescan: plugin 56984 shows only TLSv1.2/TLSv1.3.",
        "effort": "Low per server; the work is confirming no legacy clients depend on it.",
    },
    {
        "title": "Turn on TLS 1.3",
        "match": ["Enable TLS 1.3"],
        "why": "TLS 1.3 is required for hybrid post-quantum key exchange and removes weak cipher "
               "options.",
        "steps": [
            "nginx or Apache on OpenSSL 1.1.1+: add TLSv1.3 to the protocol list (see the step above).",
            "Windows: TLS 1.3 server support needs Windows Server 2022 or later; on older Windows, "
            "treat this as Long term (OS upgrade).",
            "Java services: JDK 11+ supports TLS 1.3; check jdk.tls.server.protocols.",
            "Appliances: check whether current firmware supports TLS 1.3.",
        ],
        "verify": "openssl s_client -tls1_3 -connect host:port should succeed. Rescan: plugin 56984 "
                  "lists TLSv1.3.",
        "effort": "Low where the platform supports it; otherwise it is an upgrade item.",
    },
    {
        "title": "Replace self-signed certificates with enterprise-CA certificates",
        "match": ["Issue from enterprise CA"],
        "why": "Self-signed certs cannot be trusted or managed centrally, and they hide from "
               "renewal automation.",
        "steps": [
            "Identify the owner and purpose. Management and admin ports still need a trusted cert.",
            "Request a cert from the enterprise CA through your CLM, with the hostname (and IP if "
            "users connect by IP) in the SAN.",
            "Windows RDP (port 3389): use AD CS auto-enrollment with the Group Policy setting "
            "'Server authentication certificate template' under Remote Desktop Session Host > "
            "Security, so RDP certs issue and renew automatically.",
            "Install the cert and chain, then add the endpoint to CLM inventory with automated renewal.",
        ],
        "verify": "The issuer shown by openssl s_client is your enterprise CA. Rescan: plugins 57582 "
                  "(self-signed) and 51192 (cannot be trusted) should clear.",
        "effort": "15-45 minutes per endpoint; RDP fleets can be handled once through Group Policy.",
    },
    {
        "title": "Replace vendor default certificates",
        "match": ["Replace vendor default cert"],
        "why": "Factory certificates are shared or untrusted defaults that your PKI cannot manage "
               "or renew.",
        "steps": [
            "Find the vendor's 'custom certificate' procedure. Most appliances can generate a CSR "
            "on the device or import a key, cert and chain.",
            "Sign the CSR with the enterprise CA through your CLM, then import the cert and chain.",
            "Prefer ACME, SCEP or EST enrollment where the appliance supports it, so renewal is "
            "automatic.",
            "Tenable Nessus scanners: install a custom server certificate (see Tenable's 'custom "
            "SSL server certificate' documentation; nessuscli import-certs).",
        ],
        "verify": "The issuer is your enterprise CA, not the vendor. Rescan: plugin 51192 clears.",
        "effort": "Varies by vendor: 15 minutes to an hour; some need a service restart.",
    },
    {
        "title": "Put manually renewed CA certificates on automated renewal",
        "match": ["Enroll in CLM / ACME"],
        "why": "Public TLS validity drops to 100 days in March 2027 and 47 days in March 2029; "
               "manual renewal will not keep up.",
        "steps": [
            "Add the endpoint to your CLM inventory (discovery or import).",
            "Pick a renewal mechanism: your CLM's agent or push driver; an ACME client (certbot, "
            "win-acme, or cert-manager on Kubernetes) where the CA supports ACME; or AD CS "
            "auto-enrollment for Windows.",
            "Renew at about two-thirds of the certificate's lifetime and alert on failure.",
            "Force one renewal now to prove it works end to end.",
        ],
        "verify": "A forced renewal installs a new cert without manual steps. On the next scans the "
                  "agent's Automation column should change to 'likely automated'.",
        "effort": "1-2 hours per platform pattern; then near zero per endpoint.",
    },
]


def steps_text(item):
    return "\n".join(f"{i}. {s}" for i, s in enumerate(item["steps"], 1))
