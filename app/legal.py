POLICY_VERSION = "2026.1"
LAST_UPDATED = "2026-12-20"

LEGAL_DOCUMENTS = {
    "privacy": {
        "id": "privacy",
        "title": "Privacy Policy & Data Minimization Notice",
        "version": POLICY_VERSION,
        "updated_at": LAST_UPDATED,
        "summary": "Collects only strictly necessary operational & RBAC account data; all reports, projects, and logs are AES-256-GCM encrypted at rest.",
        "sections": [
            {
                "heading": "1. Data Minimization (Only Necessary Data)",
                "body": "Edama Security collects strictly necessary identity fields (username, work email, full name, RBAC role) required for authentication, authorization, and auditability. Passwords are salted and hashed with PBKDF2-SHA256 (310,000 iterations). We do not sell, rent, or profile user data.",
            },
            {
                "heading": "2. Encryption at Rest & Ephemeral Scan Workspaces",
                "body": "Projects, unified security reports, vulnerabilities, risk dossiers, threat intelligence feeds, and audit logs are encrypted at rest with AES-256-GCM. Git tokens and registry credentials provided for a scan are used strictly inside ephemeral scan workspaces that are purged immediately upon scan completion.",
            },
            {
                "heading": "3. Data Subject Rights (GDPR / CCPA / India DPDP)",
                "body": "Authorized administrators and users may inspect, export, rectify, or delete their account records and withdraw optional analytics consent at any time via Privacy Preferences or Team & RBAC Settings.",
            },
        ],
    },
    "terms": {
        "id": "terms",
        "title": "Terms & Conditions of Service",
        "version": POLICY_VERSION,
        "updated_at": LAST_UPDATED,
        "summary": "Authorized security testing rules, acceptable use, customer ownership of scan artifacts, and liability limitations.",
        "sections": [
            {
                "heading": "1. Authorized Target Requirement",
                "body": "You represent and warrant that you own or hold explicit written authorization to scan every Git repository, container image, infrastructure manifest, and live web URL submitted to Edama Security (including OWASP ZAP DAST probes).",
            },
            {
                "heading": "2. Ownership & Intellectual Property",
                "body": "Your organization retains 100% ownership of all source code, scan results, risk dossiers, compliance reports, and exported PDFs. Edama Security provides automated security posture correlation on an 'AS IS' governance-support basis and does not constitute formal legal certification.",
            },
            {
                "heading": "3. Acceptable Use & Rate Limits",
                "body": "API endpoints are protected by automated rate limiting and RBAC controls. Attempting to bypass authentication, probe unauthorized hosts, or disrupt shared worker nodes is strictly prohibited.",
            },
        ],
    },
    "cookies": {
        "id": "cookies",
        "title": "Cookie Policy & Consent Preferences",
        "version": POLICY_VERSION,
        "updated_at": LAST_UPDATED,
        "summary": "Uses one strictly necessary HttpOnly session cookie for authentication; optional product analytics is disabled by default.",
        "sections": [
            {
                "heading": "1. Strictly Necessary Security Cookie",
                "body": "Edama Security sets an HttpOnly, SameSite=Lax cookie (`sentinelmesh_token`) solely to authenticate your active session and prevent unauthorized access. This cookie cannot be disabled when signed in.",
            },
            {
                "heading": "2. Optional Product Analytics (Opt-In Only)",
                "body": "If you explicitly opt in, Edama Security records anonymized view/feature usage counters in its encrypted database to help your platform team understand tool adoption. No third-party ad cookies, fingerprinting, or cross-site trackers are ever used.",
            },
        ],
    },
    "refund": {
        "id": "refund",
        "title": "Refund, Cancellation & SLA Policy",
        "version": POLICY_VERSION,
        "updated_at": LAST_UPDATED,
        "summary": "Clear commercial licensing, 14-day enterprise refund window, cancellation rights, and support SLA terms.",
        "sections": [
            {
                "heading": "1. Self-Hosted / Community vs. Commercial Support Tiers",
                "body": "Self-hosted open deployments carry no subscription fee. For commercial enterprise support or managed cloud subscriptions, customers may cancel at any time prior to the next billing cycle with zero cancellation penalties.",
            },
            {
                "heading": "2. 14-Day Refund Guarantee",
                "body": "Annual or monthly commercial subscriptions are eligible for a full refund within 14 calendar days of initial purchase if the platform fails to meet documented deployment specifications and support cannot remediate within 5 business days.",
            },
            {
                "heading": "3. Pro-Rata SLA Credits",
                "body": "Managed enterprise deployments carry a 99.9% API availability commitment; verified SLA shortfalls are credited pro-rata on the following invoice.",
            },
        ],
    },
    "third_party": {
        "id": "third_party",
        "title": "Third-Party Embeds, External Feeds & Image Copyright",
        "version": POLICY_VERSION,
        "updated_at": LAST_UPDATED,
        "summary": "Zero third-party ad/social embeds; transparent disclosure of external CVE feeds and open-source licenses.",
        "sections": [
            {
                "heading": "1. Zero Third-Party Web Embeds or External Scripts",
                "body": "The Edama Security web console loads 100% self-hosted HTML, CSS, JavaScript, and inline SVG charts. No external CDNs, analytics pixels, social widgets, or third-party iframes are embedded in the UI.",
            },
            {
                "heading": "2. External Threat Intelligence Feeds (Backend Only)",
                "body": "When Zero-Day Threat Intel sync is triggered by an authorized user, the backend queries public authoritative feeds: CISA KEV (cisa.gov), NVD CVE API 2.0 (nist.gov), OSV.dev (osv.dev), and FIRST EPSS (first.org). Only public CVE/package names (no source code or secrets) are queried.",
            },
            {
                "heading": "3. Image & Asset Copyright & Open-Source Attribution",
                "body": "All UI vector icons and charts are original inline SVGs authored for Edama Security. Scanner engines remain the property of their respective maintainers (Semgrep, Aqua Trivy, Bridgecrew Checkov, OWASP ZAP, ReportLab).",
            },
        ],
    },
    "legal_risks": {
        "id": "legal_risks",
        "title": "Applicable Local Laws & Enterprise Legal Risk Disclosures",
        "version": POLICY_VERSION,
        "updated_at": LAST_UPDATED,
        "summary": "Jurisdictional compliance obligations (GDPR, CCPA, DPDP, Computer Misuse laws, Export Controls) and DAST authorization notice.",
        "sections": [
            {
                "heading": "1. Cybercrime & Computer Access Statutes",
                "body": "Running active DAST probes (OWASP ZAP) against third-party systems without explicit authorization may violate local computer misuse laws (e.g., US CFAA, UK Computer Misuse Act, India IT Act § 43/66, EU NIS2). Always restrict scan targets to assets you own or are contractually authorized to test.",
            },
            {
                "heading": "2. Regional Data Protection & Localization",
                "body": "Deployments operating in the EU/EEA (GDPR), California (CCPA/CPRA), India (DPDP Act 2023), or regulated healthcare/finance sectors (HIPAA, PCI-DSS) should enable TLS termination, restrict network egress, configure persistent KMS-backed `DB_ENCRYPTION_KEY`, and enforce RBAC project scoping.",
            },
            {
                "heading": "3. Export Control & Cryptography Notice",
                "body": "Edama Security uses standard AES-256-GCM encryption for data at rest. Organizations are responsible for complying with applicable local cryptographic and export regulations.",
            },
        ],
    },
}


def list_legal_summaries() -> list[dict]:
    return [
        {
            "id": d["id"],
            "title": d["title"],
            "version": d["version"],
            "updated_at": d["updated_at"],
            "summary": d["summary"],
        }
        for d in LEGAL_DOCUMENTS.values()
    ]


def get_legal_document(doc_id: str) -> dict | None:
    return LEGAL_DOCUMENTS.get(doc_id.strip().lower())
