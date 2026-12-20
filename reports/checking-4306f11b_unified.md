# Unified DevSecOps Security Report: `checking`

## Scan Overview
- **Scan ID:** `checking-4306f11b`
- **Report Version:** 2.0
- **Started (UTC):** 2026-12-17T12:12:06.831204+00:00
- **Completed (UTC):** 2026-12-17T12:14:56.038293+00:00
- **Duration (seconds):** 169.21
- **Risk Rating:** **CRITICAL** (Risk Score: 100/100)
- **Threat Score:** **74/100** (HIGH)
- **Scanners Executed:** SAST, SCA, IAC, CONTAINER, DAST
- **Git Target:** `https://github.com/vivekkontham/devsecops-test.git` (branch: `main`, commit: `17b8cd2`)
- **Container Target:** `ubuntu:tenacious-20261214.1`
- **Web Target (DAST):** `https://www.webpagetest.org/`

## Severity Summary
| Critical | High | Medium | Low | Info | Total | Risk Score | Rating |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| 0 | 12 | 9 | 7 | 8 | **36** | 100/100 | **CRITICAL** |

## Breakdown by Security Domain
| Domain | Critical | High | Medium | Low | Info | Total |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **SAST** | 0 | 4 | 7 | 0 | 2 | **13** |
| **CONTAINER** | 0 | 8 | 0 | 0 | 0 | **8** |
| **DAST** | 0 | 0 | 2 | 7 | 6 | **15** |

## Scanner Execution & Health Telemetry
| Domain | Tool | Status | Exit Code | Findings | Duration (s) | Version | Notes / Errors |
| :--- | :--- | :--- | :---: | :---: | :---: | :--- | :--- |
| SAST | semgrep | **SUCCEEDED_WITH_FINDINGS** | 0 | 13 | 131.57 | 1.189.0 | Syntax error at line /src/svc.json:1:  missing element |
| SCA | trivy-fs | **FAILED** | 1 | 0 | 131.77 | N/A | 2026-12-17T12:12:18Z	INFO	[vulndb] Need to update DB 2026-12-17T12:12:18Z	INFO	[vulndb] Downloading vulnerability DB... 2026-12-17T12:12:18Z	INFO	[vulndb] Do... |
| IAC | checkov | **FAILED** | 2 | 0 | 131.66 | N/A | usage: checkov [-h] [-v] [--support] [-d DIRECTORY] [--add-check]                [-f FILE [FILE ...]] [--skip-path SKIP_PATH]                [--external-chec... |
| CONTAINER | trivy-image | **SUCCEEDED_WITH_FINDINGS** | 0 | 8 | 133.22 | N/A | OK |
| DAST | owasp-zap | **SUCCEEDED_WITH_FINDINGS** | 0 | 15 | 160.88 | 2.17.1 | OK |

## Executive Risk Summary
- Application `checking` completed 3/5 security domain scans with an overall risk rating of CRITICAL (risk score: 100/100).
- Total findings detected: 36 (0 Critical, 12 High, 9 Medium, 7 Low, 8 Info).
- Identified 6 distinct CVEs across dependencies and container layers.
- Mapped weaknesses to 19 distinct CWE categories.
- Scanner warnings/failures occurred in: SCA (trivy-fs), IAC (checkov). Review Scanner Execution Telemetry for error details.

## Prioritized Remediation Roadmap
1. **[P1 - Urgent] Critical & High Vulnerabilities:** Address 0 critical and 12 high severity issues across code, packages, and web endpoints before production release.
2. **[P1 - Dependency Patching] Software Composition & Container:** Upgrade vulnerable packages with available fixes: stdlib, golang.org/x/net.
3. **[P2 - Runtime & HTTP Hardening] Dynamic Application Security:** Resolve 15 runtime web alerts (security headers, transport/cookie hardening, input validation).

## Threat Score & Cross-Domain Security Graph
- **Composite Threat Score:** **74/100** (HIGH)
- **Score Breakdown:** Severity Exposure=45/45, Exploitability & Secrets=12/20, Cross-Domain Correlation=13/25, Remediation Friction=4/10
- **Graph Topology:** 75 nodes, 94 edges, 1 cross-domain attack chains

### Correlated Attack Chains (SAST / SCA / IaC / Container / DAST)
- **[MEDIUM] Static Risk (SAST) + Live Web Exposure (DAST)** (+7 threat pts): Static issues in SAST coexist with 15 live HTTP/runtime alerts in DAST, exposing weaknesses to external requests.

## Package Upgrade Targets (SCA & Container)
| Package | Installed | Fixed Version(s) | Highest Severity | CVEs |
| :--- | :--- | :--- | :---: | :--- |
| `stdlib` | `v1.27.4` | `1.26.12, 1.27.5, 1.27.5` | **HIGH** | CVE-2026-97044, CVE-2026-97047, CVE-2026-97048, CVE-2026-97049, CVE-2026-97050, CVE-2026-97053 |
| `golang.org/x/net` | `v0.62.0` | `0.64.0` | **HIGH** | CVE-2026-97044, CVE-2026-97047 |

## Top Affected Files / Assets
| Location | Findings | Highest Severity | Domains |
| :--- | :---: | :---: | :--- |
| `usr/bin/pebble (stdlib@v1.27.4)` | 6 | **HIGH** | CONTAINER |
| `usr/bin/pebble (golang.org/x/net@v0.62.0)` | 2 | **HIGH** | CONTAINER |
| `/src/Installation/configsync/README.md:9` | 1 | **HIGH** | SAST |
| `/src/Installation/configsync/README.md:16` | 1 | **HIGH** | SAST |
| `/src/Installation/sonarqube/sonar.yml:408` | 1 | **HIGH** | SAST |
| `/src/java-service/Dockerfile:3` | 1 | **HIGH** | SAST |
| `https://www.webpagetest.org/ (5 occurrences)` | 5 | **MEDIUM** | DAST |
| `/src/Installation/Jenkins/Intial/deploy.yaml:21` | 1 | **MEDIUM** | SAST |
| `/src/Installation/Jenkins/helm/jenkins/templates/deployment.yaml:21` | 1 | **MEDIUM** | SAST |
| `/src/Installation/Jenkins/helm/jenkins/test.yaml:89` | 1 | **MEDIUM** | SAST |
| `/src/Installation/Jenkins/kustomize/base/deployment.yaml:20` | 1 | **MEDIUM** | SAST |
| `/src/Installation/sonarqube/sonarqube.yaml:38` | 1 | **MEDIUM** | SAST |
| `/src/Installation/sonarqube/sonarqube.yaml:89` | 1 | **MEDIUM** | SAST |
| `/src/python/main.py:22` | 1 | **MEDIUM** | SAST |
| `https://www.webpagetest.org/ (2 occurrences)` | 2 | **LOW** | DAST |

## AI Compliance & Remediation Analysis
AI enrichment failed gracefully (ollama @ http://host.docker.internal:11434/v1 model=qwen3.5:4b): Error code: 500 - llama-server process no longer running: unknown 

## All Detailed Findings (36 Total)
| ID | Severity | Domain | Scanner | Rule ID | Title | Location |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `FND-0001` | **HIGH** | SAST | Semgrep | `generic.secrets.security.detected-github-token.detected-github-token` | GitHub Token detected | `/src/Installation/configsync/README.md:9` |
| `FND-0002` | **HIGH** | SAST | Semgrep | `generic.secrets.security.detected-github-token.detected-github-token` | GitHub Token detected | `/src/Installation/configsync/README.md:16` |
| `FND-0003` | **HIGH** | SAST | Semgrep | `generic.secrets.security.detected-generic-secret.detected-generic-secret` | Generic Secret detected | `/src/Installation/sonarqube/sonar.yml:408` |
| `FND-0004` | **HIGH** | SAST | Semgrep | `dockerfile.security.missing-user-entrypoint.missing-user-entrypoint` | By not specifying a USER, a program in the container may run as 'root'. This is a security hazard. If an attacker can control a process running as root, they may have control ov... | `/src/java-service/Dockerfile:3` |
| `FND-0005` | **HIGH** | CONTAINER | Trivy | `CVE-2026-97044` | Conversion of Unicode hostnames to ASCII did not limit the maximum siz ... | `usr/bin/pebble (golang.org/x/net@v0.62.0)` |
| `FND-0006` | **HIGH** | CONTAINER | Trivy | `CVE-2026-97047` | A malicious backend returning a very large number of trailers could ca ... | `usr/bin/pebble (golang.org/x/net@v0.62.0)` |
| `FND-0007` | **HIGH** | CONTAINER | Trivy | `CVE-2026-97044` | Conversion of Unicode hostnames to ASCII did not limit the maximum siz ... | `usr/bin/pebble (stdlib@v1.27.4)` |
| `FND-0008` | **HIGH** | CONTAINER | Trivy | `CVE-2026-97047` | A malicious backend returning a very large number of trailers could ca ... | `usr/bin/pebble (stdlib@v1.27.4)` |
| `FND-0009` | **HIGH** | CONTAINER | Trivy | `CVE-2026-97048` | A maliciously-crafted Content-Type or Content-Disposition header could ... | `usr/bin/pebble (stdlib@v1.27.4)` |
| `FND-0010` | **HIGH** | CONTAINER | Trivy | `CVE-2026-97049` | A Content-Disposition header containing a small field and/or file name ... | `usr/bin/pebble (stdlib@v1.27.4)` |
| `FND-0011` | **HIGH** | CONTAINER | Trivy | `CVE-2026-97050` | When using the ReportErrorsWithLegacySemantics(true) option (always se ... | `usr/bin/pebble (stdlib@v1.27.4)` |
| `FND-0012` | **HIGH** | CONTAINER | Trivy | `CVE-2026-97053` | Under certain circumstances, an HTTPS proxy could observe the content  ... | `usr/bin/pebble (stdlib@v1.27.4)` |
| `FND-0013` | **MEDIUM** | SAST | Semgrep | `yaml.kubernetes.security.allow-privilege-escalation-no-securitycontext.allow-privilege-escalation-no-securitycontext` | In Kubernetes, each pod runs in its own isolated environment with its own set of security policies. However, certain container images may contain `setuid` or `setgid` binaries t... | `/src/Installation/Jenkins/Intial/deploy.yaml:21` |
| `FND-0014` | **MEDIUM** | SAST | Semgrep | `yaml.kubernetes.security.allow-privilege-escalation-no-securitycontext.allow-privilege-escalation-no-securitycontext` | In Kubernetes, each pod runs in its own isolated environment with its own set of security policies. However, certain container images may contain `setuid` or `setgid` binaries t... | `/src/Installation/Jenkins/helm/jenkins/templates/deployment.yaml:21` |
| `FND-0015` | **MEDIUM** | SAST | Semgrep | `yaml.kubernetes.security.allow-privilege-escalation-no-securitycontext.allow-privilege-escalation-no-securitycontext` | In Kubernetes, each pod runs in its own isolated environment with its own set of security policies. However, certain container images may contain `setuid` or `setgid` binaries t... | `/src/Installation/Jenkins/helm/jenkins/test.yaml:89` |
| `FND-0016` | **MEDIUM** | SAST | Semgrep | `yaml.kubernetes.security.allow-privilege-escalation-no-securitycontext.allow-privilege-escalation-no-securitycontext` | In Kubernetes, each pod runs in its own isolated environment with its own set of security policies. However, certain container images may contain `setuid` or `setgid` binaries t... | `/src/Installation/Jenkins/kustomize/base/deployment.yaml:20` |
| `FND-0017` | **MEDIUM** | SAST | Semgrep | `yaml.kubernetes.security.allow-privilege-escalation-no-securitycontext.allow-privilege-escalation-no-securitycontext` | In Kubernetes, each pod runs in its own isolated environment with its own set of security policies. However, certain container images may contain `setuid` or `setgid` binaries t... | `/src/Installation/sonarqube/sonarqube.yaml:38` |
| `FND-0018` | **MEDIUM** | SAST | Semgrep | `yaml.kubernetes.security.allow-privilege-escalation-no-securitycontext.allow-privilege-escalation-no-securitycontext` | In Kubernetes, each pod runs in its own isolated environment with its own set of security policies. However, certain container images may contain `setuid` or `setgid` binaries t... | `/src/Installation/sonarqube/sonarqube.yaml:89` |
| `FND-0019` | **MEDIUM** | SAST | Semgrep | `python.flask.security.audit.app-run-param-config.avoid_app_run_with_bad_host` | Running flask app with host 0.0.0.0 could expose the server publicly. | `/src/python/main.py:22` |
| `FND-0020` | **MEDIUM** | DAST | OWASP ZAP | `ZAP-10038` | Content Security Policy (CSP) Header Not Set | `https://www.webpagetest.org/ (5 occurrences)` |
| `FND-0021` | **MEDIUM** | DAST | OWASP ZAP | `ZAP-10098` | Cross-Domain Misconfiguration | `https://www.webpagetest.org/ (5 occurrences)` |
| `FND-0022` | **LOW** | DAST | OWASP ZAP | `ZAP-10054` | Cookie with SameSite Attribute None | `https://www.webpagetest.org/ (1 occurrence)` |
| `FND-0023` | **LOW** | DAST | OWASP ZAP | `ZAP-10054` | Cookie without SameSite Attribute | `https://www.webpagetest.org/ (2 occurrences)` |
| `FND-0024` | **LOW** | DAST | OWASP ZAP | `ZAP-10009` | In Page Banner Information Leak | `https://www.webpagetest.org/work/ (1 occurrence)` |
| `FND-0025` | **LOW** | DAST | OWASP ZAP | `ZAP-10063` | Permissions Policy Header Not Set | `https://www.webpagetest.org/forums/calendar.php (5 occurrences)` |
| `FND-0026` | **LOW** | DAST | OWASP ZAP | `ZAP-10035` | Strict-Transport-Security Header Not Set | `https://www.webpagetest.org/ (5 occurrences)` |
| `FND-0027` | **LOW** | DAST | OWASP ZAP | `ZAP-10096` | Timestamp Disclosure - Unix | `https://www.webpagetest.org/ (5 occurrences)` |
| `FND-0028` | **LOW** | DAST | OWASP ZAP | `ZAP-10021` | X-Content-Type-Options Header Missing | `https://www.webpagetest.org/robots.txt (1 occurrence)` |
| `FND-0029` | **INFO** | SAST | Semgrep | `yaml.kubernetes.security.run-as-non-root.run-as-non-root` | When running containers in Kubernetes, it's important to ensure that they  are properly secured to prevent privilege escalation attacks.  One potential vulnerability is when a c... | `/src/Installation/sonarqube/sonarqube.yaml:35` |
| `FND-0030` | **INFO** | SAST | Semgrep | `yaml.kubernetes.security.run-as-non-root.run-as-non-root` | When running containers in Kubernetes, it's important to ensure that they  are properly secured to prevent privilege escalation attacks.  One potential vulnerability is when a c... | `/src/Installation/sonarqube/sonarqube.yaml:87` |
| `FND-0031` | **INFO** | DAST | OWASP ZAP | `ZAP-90033` | Loosely Scoped Cookie | `https://www.webpagetest.org/ (2 occurrences)` |
| `FND-0032` | **INFO** | DAST | OWASP ZAP | `ZAP-10109` | Modern Web Application | `https://www.webpagetest.org/ (4 occurrences)` |
| `FND-0033` | **INFO** | DAST | OWASP ZAP | `ZAP-10049` | Non-Storable Content | `https://www.webpagetest.org/ (5 occurrences)` |
| `FND-0034` | **INFO** | DAST | OWASP ZAP | `ZAP-10015` | Re-examine Cache-control Directives | `https://www.webpagetest.org/robots.txt (1 occurrence)` |
| `FND-0035` | **INFO** | DAST | OWASP ZAP | `ZAP-10112` | Session Management Response Identified | `https://www.webpagetest.org/ (4 occurrences)` |
| `FND-0036` | **INFO** | DAST | OWASP ZAP | `ZAP-10049` | Storable and Cacheable Content | `https://www.webpagetest.org/results/ (2 occurrences)` |

### Full Finding Specifications

#### FND-0001 — [HIGH] GitHub Token detected
- **Domain / Scanner:** SAST / Semgrep
- **Rule ID:** `generic.secrets.security.detected-github-token.detected-github-token`
- **Location:** `/src/Installation/configsync/README.md:9`
- **Risk Attributes:** Confidence: LOW, Impact: MEDIUM, Likelihood: LOW
- **Standards:** A07:2021 - Identification and Authentication Failures, A07:2025 - Authentication Failures, CWE-798: Use of Hard-coded Credentials, Hard-coded Secrets
- **Description:** GitHub Token detected
- **Remediation:** Review the flagged code path, validate untrusted inputs, and refactor using secure library primitives.
- **Code / Config Snippet:**
```
requires login
```
- **References:** https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures, https://semgrep.dev/r/generic.secrets.security.detected-github-token.detected-github-token

#### FND-0002 — [HIGH] GitHub Token detected
- **Domain / Scanner:** SAST / Semgrep
- **Rule ID:** `generic.secrets.security.detected-github-token.detected-github-token`
- **Location:** `/src/Installation/configsync/README.md:16`
- **Risk Attributes:** Confidence: LOW, Impact: MEDIUM, Likelihood: LOW
- **Standards:** A07:2021 - Identification and Authentication Failures, A07:2025 - Authentication Failures, CWE-798: Use of Hard-coded Credentials, Hard-coded Secrets
- **Description:** GitHub Token detected
- **Remediation:** Review the flagged code path, validate untrusted inputs, and refactor using secure library primitives.
- **Code / Config Snippet:**
```
requires login
```
- **References:** https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures, https://semgrep.dev/r/generic.secrets.security.detected-github-token.detected-github-token

#### FND-0003 — [HIGH] Generic Secret detected
- **Domain / Scanner:** SAST / Semgrep
- **Rule ID:** `generic.secrets.security.detected-generic-secret.detected-generic-secret`
- **Location:** `/src/Installation/sonarqube/sonar.yml:408`
- **Risk Attributes:** Confidence: LOW, Impact: MEDIUM, Likelihood: LOW
- **Standards:** A07:2021 - Identification and Authentication Failures, A07:2025 - Authentication Failures, CWE-798: Use of Hard-coded Credentials, Hard-coded Secrets
- **Description:** Generic Secret detected
- **Remediation:** Review the flagged code path, validate untrusted inputs, and refactor using secure library primitives.
- **Code / Config Snippet:**
```
requires login
```
- **References:** https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures, https://semgrep.dev/r/generic.secrets.security.detected-generic-secret.detected-generic-secret

#### FND-0004 — [HIGH] By not specifying a USER, a program in the container may run as 'root'. This is a security hazard. If an attacker can control a process running as root, they may have control ov...
- **Domain / Scanner:** SAST / Semgrep
- **Rule ID:** `dockerfile.security.missing-user-entrypoint.missing-user-entrypoint`
- **Location:** `/src/java-service/Dockerfile:3`
- **Risk Attributes:** Confidence: MEDIUM, Impact: MEDIUM, Likelihood: LOW
- **Standards:** A04:2021 - Insecure Design, A06:2025 - Insecure Design, CWE-269: Improper Privilege Management, Improper Authorization
- **Description:** By not specifying a USER, a program in the container may run as 'root'. This is a security hazard. If an attacker can control a process running as root, they may have control over the container. Ensure that the last USER in a Dockerfile is a USER other than 'root'.
- **Remediation:** Review the flagged code path, validate untrusted inputs, and refactor using secure library primitives.
- **Code / Config Snippet:**
```
requires login
```
- **References:** https://owasp.org/Top10/A04_2021-Insecure_Design, https://semgrep.dev/r/dockerfile.security.missing-user-entrypoint.missing-user-entrypoint

#### FND-0005 — [HIGH] Conversion of Unicode hostnames to ASCII did not limit the maximum siz ...
- **Domain / Scanner:** CONTAINER / Trivy
- **Rule ID:** `CVE-2026-97044`
- **Location:** `usr/bin/pebble (golang.org/x/net@v0.62.0)`
- **Package:** `golang.org/x/net` | Installed: `v0.62.0` | Fixed: `0.64.0` | Ecosystem: `gobinary`
- **Standards:** CVE:CVE-2026-97044, CWE-770
- **Description:** Conversion of Unicode hostnames to ASCII did not limit the maximum size of DNS labels, resulting in potential excessive CPU consumption while processing a long, invalid hostname. IDNA processing now checks the length of labels for validity before conversion.
- **Remediation:** Upgrade `golang.org/x/net` from `v0.62.0` to `0.64.0`.
- **References:** https://avd.aquasec.com/nvd/cve-2026-97044, https://advisory.echohq.com/cve/CVE-2026-97044, https://go.dev/cl/851666, https://go.dev/cl/851765, https://go.dev/cl/868821, https://go.dev/cl/868822, https://go.dev/issue/82374, https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI

#### FND-0006 — [HIGH] A malicious backend returning a very large number of trailers could ca ...
- **Domain / Scanner:** CONTAINER / Trivy
- **Rule ID:** `CVE-2026-97047`
- **Location:** `usr/bin/pebble (golang.org/x/net@v0.62.0)`
- **Package:** `golang.org/x/net` | Installed: `v0.62.0` | Fixed: `0.64.0` | Ecosystem: `gobinary`
- **Standards:** CVE:CVE-2026-97047, CWE-407
- **Description:** A malicious backend returning a very large number of trailers could cause excessive consumption in ReverseProxy, due to inefficient trailer deduplication in the net/http server. The server now handles deduplication of large numbers of trailers more efficiently.
- **Remediation:** Upgrade `golang.org/x/net` from `v0.62.0` to `0.64.0`.
- **References:** https://avd.aquasec.com/nvd/cve-2026-97047, https://advisory.echohq.com/cve/CVE-2026-97047, https://go.dev/cl/862201, https://go.dev/cl/868107, https://go.dev/cl/868481, https://go.dev/cl/868821, https://go.dev/issue/82948, https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI

#### FND-0007 — [HIGH] Conversion of Unicode hostnames to ASCII did not limit the maximum siz ...
- **Domain / Scanner:** CONTAINER / Trivy
- **Rule ID:** `CVE-2026-97044`
- **Location:** `usr/bin/pebble (stdlib@v1.27.4)`
- **Package:** `stdlib` | Installed: `v1.27.4` | Fixed: `1.26.12, 1.27.5` | Ecosystem: `gobinary`
- **Standards:** CVE:CVE-2026-97044, CWE-770
- **Description:** Conversion of Unicode hostnames to ASCII did not limit the maximum size of DNS labels, resulting in potential excessive CPU consumption while processing a long, invalid hostname. IDNA processing now checks the length of labels for validity before conversion.
- **Remediation:** Upgrade `stdlib` from `v1.27.4` to `1.26.12, 1.27.5`.
- **References:** https://avd.aquasec.com/nvd/cve-2026-97044, https://advisory.echohq.com/cve/CVE-2026-97044, https://go.dev/cl/851666, https://go.dev/cl/851765, https://go.dev/cl/868821, https://go.dev/cl/868822, https://go.dev/issue/82374, https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI

#### FND-0008 — [HIGH] A malicious backend returning a very large number of trailers could ca ...
- **Domain / Scanner:** CONTAINER / Trivy
- **Rule ID:** `CVE-2026-97047`
- **Location:** `usr/bin/pebble (stdlib@v1.27.4)`
- **Package:** `stdlib` | Installed: `v1.27.4` | Fixed: `1.26.12, 1.27.5` | Ecosystem: `gobinary`
- **Standards:** CVE:CVE-2026-97047, CWE-407
- **Description:** A malicious backend returning a very large number of trailers could cause excessive consumption in ReverseProxy, due to inefficient trailer deduplication in the net/http server. The server now handles deduplication of large numbers of trailers more efficiently.
- **Remediation:** Upgrade `stdlib` from `v1.27.4` to `1.26.12, 1.27.5`.
- **References:** https://avd.aquasec.com/nvd/cve-2026-97047, https://advisory.echohq.com/cve/CVE-2026-97047, https://go.dev/cl/862201, https://go.dev/cl/868107, https://go.dev/cl/868481, https://go.dev/cl/868821, https://go.dev/issue/82948, https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI

#### FND-0009 — [HIGH] A maliciously-crafted Content-Type or Content-Disposition header could ...
- **Domain / Scanner:** CONTAINER / Trivy
- **Rule ID:** `CVE-2026-97048`
- **Location:** `usr/bin/pebble (stdlib@v1.27.4)`
- **Package:** `stdlib` | Installed: `v1.27.4` | Fixed: `1.26.12, 1.27.5` | Ecosystem: `gobinary`
- **Standards:** CVE:CVE-2026-97048, CWE-1325
- **Description:** A maliciously-crafted Content-Type or Content-Disposition header could cause excessive allocations in parsing, by including large numbers of unused RFC 2231 continuation parameters. This affects net/http.Request form parsing, net/http/httputil.ReverseProxy, and mime/multipart.Reader.
- **Remediation:** Upgrade `stdlib` from `v1.27.4` to `1.26.12, 1.27.5`.
- **References:** https://avd.aquasec.com/nvd/cve-2026-97048, https://go.dev/cl/870223, https://go.dev/issue/83243, https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI, https://linux.oracle.com/cve/CVE-2026-97048.html, https://linux.oracle.com/errata/ELSA-2026-115888.html, https://pkg.go.dev/vuln/GO-2026-7037

#### FND-0010 — [HIGH] A Content-Disposition header containing a small field and/or file name ...
- **Domain / Scanner:** CONTAINER / Trivy
- **Rule ID:** `CVE-2026-97049`
- **Location:** `usr/bin/pebble (stdlib@v1.27.4)`
- **Package:** `stdlib` | Installed: `v1.27.4` | Fixed: `1.26.12, 1.27.5` | Ecosystem: `gobinary`
- **Standards:** CVE:CVE-2026-97049, CWE-401
- **Description:** A Content-Disposition header containing a small field and/or file name in a long header value (filled with spaces or other parameters) pinned the entire header in memory while only counting the field and file name against parsing limits.
- **Remediation:** Upgrade `stdlib` from `v1.27.4` to `1.26.12, 1.27.5`.
- **References:** https://avd.aquasec.com/nvd/cve-2026-97049, https://go.dev/cl/870224, https://go.dev/issue/83244, https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI, https://linux.oracle.com/cve/CVE-2026-97049.html, https://linux.oracle.com/errata/ELSA-2026-115888.html, https://pkg.go.dev/vuln/GO-2026-7039

#### FND-0011 — [HIGH] When using the ReportErrorsWithLegacySemantics(true) option (always se ...
- **Domain / Scanner:** CONTAINER / Trivy
- **Rule ID:** `CVE-2026-97050`
- **Location:** `usr/bin/pebble (stdlib@v1.27.4)`
- **Package:** `stdlib` | Installed: `v1.27.4` | Fixed: `1.27.5` | Ecosystem: `gobinary`
- **Standards:** CVE:CVE-2026-97050, CWE-405
- **Description:** When using the ReportErrorsWithLegacySemantics(true) option (always set by encoding/json, off by default in encoding/json/v2), a malicious input could cause decoding to construct a large number of error values, leading to CPU and/or memory consumption disproportionate to the input size.
- **Remediation:** Upgrade `stdlib` from `v1.27.4` to `1.27.5`.
- **References:** https://avd.aquasec.com/nvd/cve-2026-97050, https://go.dev/cl/870225, https://go.dev/cl/871243, https://go.dev/issue/83251, https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI, https://linux.oracle.com/cve/CVE-2026-97050.html, https://linux.oracle.com/errata/ELSA-2026-115888.html, https://pkg.go.dev/vuln/GO-2026-7038

#### FND-0012 — [HIGH] Under certain circumstances, an HTTPS proxy could observe the content  ...
- **Domain / Scanner:** CONTAINER / Trivy
- **Rule ID:** `CVE-2026-97053`
- **Location:** `usr/bin/pebble (stdlib@v1.27.4)`
- **Package:** `stdlib` | Installed: `v1.27.4` | Fixed: `1.26.12, 1.27.5` | Ecosystem: `gobinary`
- **Standards:** CVE:CVE-2026-97053, CWE-923
- **Description:** Under certain circumstances, an HTTPS proxy could observe the content of HTTPS requests sent by a net/http client. If the client is configured to use an https:// proxy, and the client sends an unencrypted HTTP request to some target host via the proxy, the encrypted connection to the proxy was improperly placed in the client connection pool under the address of the target host. A subsequent encrypted HTTPS request to that target would then be sent directly to the proxy.
- **Remediation:** Upgrade `stdlib` from `v1.27.4` to `1.26.12, 1.27.5`.
- **References:** https://avd.aquasec.com/nvd/cve-2026-97053, https://go.dev/cl/865664, https://go.dev/cl/865947, https://go.dev/cl/867325, https://go.dev/issue/83349, https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI, https://linux.oracle.com/cve/CVE-2026-97053.html, https://linux.oracle.com/errata/ELSA-2026-115888.html

#### FND-0013 — [MEDIUM] In Kubernetes, each pod runs in its own isolated environment with its own set of security policies. However, certain container images may contain `setuid` or `setgid` binaries t...
- **Domain / Scanner:** SAST / Semgrep
- **Rule ID:** `yaml.kubernetes.security.allow-privilege-escalation-no-securitycontext.allow-privilege-escalation-no-securitycontext`
- **Location:** `/src/Installation/Jenkins/Intial/deploy.yaml:21`
- **Risk Attributes:** Confidence: MEDIUM, Impact: MEDIUM, Likelihood: MEDIUM
- **Standards:** A05:2021 - Security Misconfiguration, A06:2017 - Security Misconfiguration, A02:2025 - Security Misconfiguration, CWE-732: Incorrect Permission Assignment for Critical Resource, Improper Authorization
- **Description:** In Kubernetes, each pod runs in its own isolated environment with its own set of security policies. However, certain container images may contain `setuid` or `setgid` binaries that could allow an attacker to perform privilege escalation and gain access to sensitive resources. To mitigate this risk, it's recommended to add a `securityContext` to the container in the pod, with the parameter `allowPrivilegeEscalation` set to `false`. This will prevent the container from running any privileged processes and limit the impact of any potential attacks. By adding a `securityContext` to your Kubernetes pod, you can help to ensure that your containerized applications are more secure and less vulnerable to privilege escalation attacks.
- **Remediation:** Review the flagged code path, validate untrusted inputs, and refactor using secure library primitives.
- **Code / Config Snippet:**
```
requires login
```
- **References:** https://kubernetes.io/docs/concepts/policy/pod-security-policy/#privilege-escalation, https://kubernetes.io/docs/tasks/configure-pod-container/security-context/, https://www.kernel.org/doc/Documentation/prctl/no_new_privs.txt, https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html#rule-4-add-no-new-privileges-flag, https://semgrep.dev/r/yaml.kubernetes.security.allow-privilege-escalation-no-securitycontext.allow-privilege-escalation-no-securitycontext

#### FND-0014 — [MEDIUM] In Kubernetes, each pod runs in its own isolated environment with its own set of security policies. However, certain container images may contain `setuid` or `setgid` binaries t...
- **Domain / Scanner:** SAST / Semgrep
- **Rule ID:** `yaml.kubernetes.security.allow-privilege-escalation-no-securitycontext.allow-privilege-escalation-no-securitycontext`
- **Location:** `/src/Installation/Jenkins/helm/jenkins/templates/deployment.yaml:21`
- **Risk Attributes:** Confidence: MEDIUM, Impact: MEDIUM, Likelihood: MEDIUM
- **Standards:** A05:2021 - Security Misconfiguration, A06:2017 - Security Misconfiguration, A02:2025 - Security Misconfiguration, CWE-732: Incorrect Permission Assignment for Critical Resource, Improper Authorization
- **Description:** In Kubernetes, each pod runs in its own isolated environment with its own set of security policies. However, certain container images may contain `setuid` or `setgid` binaries that could allow an attacker to perform privilege escalation and gain access to sensitive resources. To mitigate this risk, it's recommended to add a `securityContext` to the container in the pod, with the parameter `allowPrivilegeEscalation` set to `false`. This will prevent the container from running any privileged processes and limit the impact of any potential attacks. By adding a `securityContext` to your Kubernetes pod, you can help to ensure that your containerized applications are more secure and less vulnerable to privilege escalation attacks.
- **Remediation:** Review the flagged code path, validate untrusted inputs, and refactor using secure library primitives.
- **Code / Config Snippet:**
```
requires login
```
- **References:** https://kubernetes.io/docs/concepts/policy/pod-security-policy/#privilege-escalation, https://kubernetes.io/docs/tasks/configure-pod-container/security-context/, https://www.kernel.org/doc/Documentation/prctl/no_new_privs.txt, https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html#rule-4-add-no-new-privileges-flag, https://semgrep.dev/r/yaml.kubernetes.security.allow-privilege-escalation-no-securitycontext.allow-privilege-escalation-no-securitycontext

#### FND-0015 — [MEDIUM] In Kubernetes, each pod runs in its own isolated environment with its own set of security policies. However, certain container images may contain `setuid` or `setgid` binaries t...
- **Domain / Scanner:** SAST / Semgrep
- **Rule ID:** `yaml.kubernetes.security.allow-privilege-escalation-no-securitycontext.allow-privilege-escalation-no-securitycontext`
- **Location:** `/src/Installation/Jenkins/helm/jenkins/test.yaml:89`
- **Risk Attributes:** Confidence: MEDIUM, Impact: MEDIUM, Likelihood: MEDIUM
- **Standards:** A05:2021 - Security Misconfiguration, A06:2017 - Security Misconfiguration, A02:2025 - Security Misconfiguration, CWE-732: Incorrect Permission Assignment for Critical Resource, Improper Authorization
- **Description:** In Kubernetes, each pod runs in its own isolated environment with its own set of security policies. However, certain container images may contain `setuid` or `setgid` binaries that could allow an attacker to perform privilege escalation and gain access to sensitive resources. To mitigate this risk, it's recommended to add a `securityContext` to the container in the pod, with the parameter `allowPrivilegeEscalation` set to `false`. This will prevent the container from running any privileged processes and limit the impact of any potential attacks. By adding a `securityContext` to your Kubernetes pod, you can help to ensure that your containerized applications are more secure and less vulnerable to privilege escalation attacks.
- **Remediation:** Review the flagged code path, validate untrusted inputs, and refactor using secure library primitives.
- **Code / Config Snippet:**
```
requires login
```
- **References:** https://kubernetes.io/docs/concepts/policy/pod-security-policy/#privilege-escalation, https://kubernetes.io/docs/tasks/configure-pod-container/security-context/, https://www.kernel.org/doc/Documentation/prctl/no_new_privs.txt, https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html#rule-4-add-no-new-privileges-flag, https://semgrep.dev/r/yaml.kubernetes.security.allow-privilege-escalation-no-securitycontext.allow-privilege-escalation-no-securitycontext

#### FND-0016 — [MEDIUM] In Kubernetes, each pod runs in its own isolated environment with its own set of security policies. However, certain container images may contain `setuid` or `setgid` binaries t...
- **Domain / Scanner:** SAST / Semgrep
- **Rule ID:** `yaml.kubernetes.security.allow-privilege-escalation-no-securitycontext.allow-privilege-escalation-no-securitycontext`
- **Location:** `/src/Installation/Jenkins/kustomize/base/deployment.yaml:20`
- **Risk Attributes:** Confidence: MEDIUM, Impact: MEDIUM, Likelihood: MEDIUM
- **Standards:** A05:2021 - Security Misconfiguration, A06:2017 - Security Misconfiguration, A02:2025 - Security Misconfiguration, CWE-732: Incorrect Permission Assignment for Critical Resource, Improper Authorization
- **Description:** In Kubernetes, each pod runs in its own isolated environment with its own set of security policies. However, certain container images may contain `setuid` or `setgid` binaries that could allow an attacker to perform privilege escalation and gain access to sensitive resources. To mitigate this risk, it's recommended to add a `securityContext` to the container in the pod, with the parameter `allowPrivilegeEscalation` set to `false`. This will prevent the container from running any privileged processes and limit the impact of any potential attacks. By adding a `securityContext` to your Kubernetes pod, you can help to ensure that your containerized applications are more secure and less vulnerable to privilege escalation attacks.
- **Remediation:** Review the flagged code path, validate untrusted inputs, and refactor using secure library primitives.
- **Code / Config Snippet:**
```
requires login
```
- **References:** https://kubernetes.io/docs/concepts/policy/pod-security-policy/#privilege-escalation, https://kubernetes.io/docs/tasks/configure-pod-container/security-context/, https://www.kernel.org/doc/Documentation/prctl/no_new_privs.txt, https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html#rule-4-add-no-new-privileges-flag, https://semgrep.dev/r/yaml.kubernetes.security.allow-privilege-escalation-no-securitycontext.allow-privilege-escalation-no-securitycontext

#### FND-0017 — [MEDIUM] In Kubernetes, each pod runs in its own isolated environment with its own set of security policies. However, certain container images may contain `setuid` or `setgid` binaries t...
- **Domain / Scanner:** SAST / Semgrep
- **Rule ID:** `yaml.kubernetes.security.allow-privilege-escalation-no-securitycontext.allow-privilege-escalation-no-securitycontext`
- **Location:** `/src/Installation/sonarqube/sonarqube.yaml:38`
- **Risk Attributes:** Confidence: MEDIUM, Impact: MEDIUM, Likelihood: MEDIUM
- **Standards:** A05:2021 - Security Misconfiguration, A06:2017 - Security Misconfiguration, A02:2025 - Security Misconfiguration, CWE-732: Incorrect Permission Assignment for Critical Resource, Improper Authorization
- **Description:** In Kubernetes, each pod runs in its own isolated environment with its own set of security policies. However, certain container images may contain `setuid` or `setgid` binaries that could allow an attacker to perform privilege escalation and gain access to sensitive resources. To mitigate this risk, it's recommended to add a `securityContext` to the container in the pod, with the parameter `allowPrivilegeEscalation` set to `false`. This will prevent the container from running any privileged processes and limit the impact of any potential attacks. By adding a `securityContext` to your Kubernetes pod, you can help to ensure that your containerized applications are more secure and less vulnerable to privilege escalation attacks.
- **Remediation:** Review the flagged code path, validate untrusted inputs, and refactor using secure library primitives.
- **Code / Config Snippet:**
```
requires login
```
- **References:** https://kubernetes.io/docs/concepts/policy/pod-security-policy/#privilege-escalation, https://kubernetes.io/docs/tasks/configure-pod-container/security-context/, https://www.kernel.org/doc/Documentation/prctl/no_new_privs.txt, https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html#rule-4-add-no-new-privileges-flag, https://semgrep.dev/r/yaml.kubernetes.security.allow-privilege-escalation-no-securitycontext.allow-privilege-escalation-no-securitycontext

#### FND-0018 — [MEDIUM] In Kubernetes, each pod runs in its own isolated environment with its own set of security policies. However, certain container images may contain `setuid` or `setgid` binaries t...
- **Domain / Scanner:** SAST / Semgrep
- **Rule ID:** `yaml.kubernetes.security.allow-privilege-escalation-no-securitycontext.allow-privilege-escalation-no-securitycontext`
- **Location:** `/src/Installation/sonarqube/sonarqube.yaml:89`
- **Risk Attributes:** Confidence: MEDIUM, Impact: MEDIUM, Likelihood: MEDIUM
- **Standards:** A05:2021 - Security Misconfiguration, A06:2017 - Security Misconfiguration, A02:2025 - Security Misconfiguration, CWE-732: Incorrect Permission Assignment for Critical Resource, Improper Authorization
- **Description:** In Kubernetes, each pod runs in its own isolated environment with its own set of security policies. However, certain container images may contain `setuid` or `setgid` binaries that could allow an attacker to perform privilege escalation and gain access to sensitive resources. To mitigate this risk, it's recommended to add a `securityContext` to the container in the pod, with the parameter `allowPrivilegeEscalation` set to `false`. This will prevent the container from running any privileged processes and limit the impact of any potential attacks. By adding a `securityContext` to your Kubernetes pod, you can help to ensure that your containerized applications are more secure and less vulnerable to privilege escalation attacks.
- **Remediation:** Review the flagged code path, validate untrusted inputs, and refactor using secure library primitives.
- **Code / Config Snippet:**
```
requires login
```
- **References:** https://kubernetes.io/docs/concepts/policy/pod-security-policy/#privilege-escalation, https://kubernetes.io/docs/tasks/configure-pod-container/security-context/, https://www.kernel.org/doc/Documentation/prctl/no_new_privs.txt, https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html#rule-4-add-no-new-privileges-flag, https://semgrep.dev/r/yaml.kubernetes.security.allow-privilege-escalation-no-securitycontext.allow-privilege-escalation-no-securitycontext

#### FND-0019 — [MEDIUM] Running flask app with host 0.0.0.0 could expose the server publicly.
- **Domain / Scanner:** SAST / Semgrep
- **Rule ID:** `python.flask.security.audit.app-run-param-config.avoid_app_run_with_bad_host`
- **Location:** `/src/python/main.py:22`
- **Risk Attributes:** Confidence: HIGH, Impact: MEDIUM, Likelihood: HIGH
- **Standards:** A01:2021 - Broken Access Control, A01:2025 - Broken Access Control, CWE-668: Exposure of Resource to Wrong Sphere, Other
- **Description:** Running flask app with host 0.0.0.0 could expose the server publicly.
- **Remediation:** Review the flagged code path, validate untrusted inputs, and refactor using secure library primitives.
- **Code / Config Snippet:**
```
requires login
```
- **References:** https://owasp.org/Top10/A01_2021-Broken_Access_Control, https://semgrep.dev/r/python.flask.security.audit.app-run-param-config.avoid_app_run_with_bad_host

#### FND-0020 — [MEDIUM] Content Security Policy (CSP) Header Not Set
- **Domain / Scanner:** DAST / OWASP ZAP
- **Rule ID:** `ZAP-10038`
- **Location:** `https://www.webpagetest.org/ (5 occurrences)`
- **Risk Attributes:** Confidence: High
- **Standards:** OWASP Top 10, CWE-693, WASC-15
- **Description:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Affected Instances (5 shown):**
  - `GET https://www.webpagetest.org/`
  - `GET https://www.webpagetest.org/forums/attachment.php`
  - `GET https://www.webpagetest.org/forums/calendar.php`
  - `GET https://www.webpagetest.org/forums/memberlist.php`
  - `GET https://www.webpagetest.org/forums/misc.php`
- **References:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP, https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html, https://www.w3.org/TR/CSP/, https://w3c.github.io/webappsec-csp/, https://web.dev/articles/csp, https://caniuse.com/#feat=contentsecuritypolicy, https://content-security-policy.com/

#### FND-0021 — [MEDIUM] Cross-Domain Misconfiguration
- **Domain / Scanner:** DAST / OWASP ZAP
- **Rule ID:** `ZAP-10098`
- **Location:** `https://www.webpagetest.org/ (5 occurrences)`
- **Risk Attributes:** Confidence: Medium
- **Standards:** OWASP Top 10, CWE-264, WASC-14
- **Description:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Affected Instances (5 shown):**
  - `GET https://www.webpagetest.org/` | evidence=`Access-Control-Allow-Origin: *`
  - `GET https://www.webpagetest.org/forums/attachment.php` | evidence=`Access-Control-Allow-Origin: *`
  - `GET https://www.webpagetest.org/forums/memberlist.php` | evidence=`Access-Control-Allow-Origin: *`
  - `GET https://www.webpagetest.org/forums/misc.php` | evidence=`Access-Control-Allow-Origin: *`
  - `GET https://www.webpagetest.org/results/` | evidence=`Access-Control-Allow-Origin: *`
- **References:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

#### FND-0022 — [LOW] Cookie with SameSite Attribute None
- **Domain / Scanner:** DAST / OWASP ZAP
- **Rule ID:** `ZAP-10054`
- **Location:** `https://www.webpagetest.org/ (1 occurrence)`
- **Risk Attributes:** Confidence: Medium
- **Standards:** OWASP Top 10, CWE-1275, WASC-13
- **Description:** A cookie has been set with its SameSite attribute set to "none", which means that the cookie can be sent as a result of a 'cross-site' request. The SameSite attribute is an effective counter measure to cross-site request forgery, cross-site script inclusion, and timing attacks.
- **Remediation:** Ensure that the SameSite attribute is set to either 'lax' or ideally 'strict' for all cookies.
- **Affected Instances (1 shown):**
  - `GET https://www.webpagetest.org/` | param=`__cf_bm` | evidence=`set-cookie: __cf_bm`
- **References:** https://datatracker.ietf.org/doc/html/draft-ietf-httpbis-cookie-same-site

#### FND-0023 — [LOW] Cookie without SameSite Attribute
- **Domain / Scanner:** DAST / OWASP ZAP
- **Rule ID:** `ZAP-10054`
- **Location:** `https://www.webpagetest.org/ (2 occurrences)`
- **Risk Attributes:** Confidence: Medium
- **Standards:** OWASP Top 10, CWE-1275, WASC-13
- **Description:** A cookie has been set without the SameSite attribute, which means that the cookie can be sent as a result of a 'cross-site' request. The SameSite attribute is an effective counter measure to cross-site request forgery, cross-site script inclusion, and timing attacks.
- **Remediation:** Ensure that the SameSite attribute is set to either 'lax' or ideally 'strict' for all cookies.
- **Affected Instances (2 shown):**
  - `GET https://www.webpagetest.org/` | param=`__cf_bm` | evidence=`set-cookie: __cf_bm`
  - `GET https://www.webpagetest.org/robots.txt` | param=`__cf_bm` | evidence=`set-cookie: __cf_bm`
- **References:** https://datatracker.ietf.org/doc/html/draft-ietf-httpbis-cookie-same-site

#### FND-0024 — [LOW] In Page Banner Information Leak
- **Domain / Scanner:** DAST / OWASP ZAP
- **Rule ID:** `ZAP-10009`
- **Location:** `https://www.webpagetest.org/work/ (1 occurrence)`
- **Risk Attributes:** Confidence: High
- **Standards:** OWASP Top 10, CWE-497, WASC-13
- **Description:** The server returned a version banner string in the response content. Such information leaks may allow attackers to further target specific issues impacting the product and version in use.
- **Remediation:** Configure the server to prevent such information leaks. For example:
Under Tomcat this is done via the "server" directive and implementation of custom error pages.
Under Apache this is done via the "ServerSignature" and "ServerTokens" directives.
- **Affected Instances (1 shown):**
  - `GET https://www.webpagetest.org/work/` | evidence=`nginx/1.18.0`
- **References:** https://wstg.owasp.org/v4.1/4-Web_Application_Security_Testing/08-Testing_for_Error_Handling/

#### FND-0025 — [LOW] Permissions Policy Header Not Set
- **Domain / Scanner:** DAST / OWASP ZAP
- **Rule ID:** `ZAP-10063`
- **Location:** `https://www.webpagetest.org/forums/calendar.php (5 occurrences)`
- **Risk Attributes:** Confidence: Medium
- **Standards:** OWASP Top 10, CWE-693, WASC-15
- **Description:** Permissions Policy Header is an added layer of security that helps to restrict from unauthorized access or usage of browser/client features by web resources. This policy ensures the user privacy by limiting or specifying the features of the browsers can be used by the web resources. Permissions Policy provides a set of standard HTTP headers that allow website owners to limit which features of browsers can be used by the page such as camera, microphone, location, full screen etc.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Permissions-Policy header.
- **Affected Instances (5 shown):**
  - `GET https://www.webpagetest.org/forums/calendar.php`
  - `GET https://www.webpagetest.org/forums/member.php`
  - `GET https://www.webpagetest.org/forums/memberlist.php`
  - `GET https://www.webpagetest.org/forums/misc.php`
  - `GET https://www.webpagetest.org/sitemap.xml`
- **References:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Permissions-Policy, https://developer.chrome.com/blog/feature-policy/, https://scotthelme.co.uk/a-new-security-header-feature-policy/, https://w3c.github.io/webappsec-feature-policy/, https://www.smashingmagazine.com/2018/12/feature-policy/

#### FND-0026 — [LOW] Strict-Transport-Security Header Not Set
- **Domain / Scanner:** DAST / OWASP ZAP
- **Rule ID:** `ZAP-10035`
- **Location:** `https://www.webpagetest.org/ (5 occurrences)`
- **Risk Attributes:** Confidence: High
- **Standards:** OWASP Top 10, CWE-319, WASC-15
- **Description:** HTTP Strict Transport Security (HSTS) is a web security policy mechanism whereby a web server declares that complying user agents (such as a web browser) are to interact with it using only secure HTTPS connections (i.e. HTTP layered over TLS/SSL). HSTS is an IETF standards track protocol and is specified in RFC 6797.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to enforce Strict-Transport-Security.
- **Affected Instances (5 shown):**
  - `GET https://www.webpagetest.org/`
  - `GET https://www.webpagetest.org/forums/attachment.php`
  - `GET https://www.webpagetest.org/forums/memberlist.php`
  - `GET https://www.webpagetest.org/forums/misc.php`
  - `GET https://www.webpagetest.org/results/`
- **References:** https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Strict_Transport_Security_Cheat_Sheet.html, https://community.owasp.org/Security_Headers, https://en.wikipedia.org/wiki/HTTP_Strict_Transport_Security, https://caniuse.com/stricttransportsecurity, https://datatracker.ietf.org/doc/html/rfc6797

#### FND-0027 — [LOW] Timestamp Disclosure - Unix
- **Domain / Scanner:** DAST / OWASP ZAP
- **Rule ID:** `ZAP-10096`
- **Location:** `https://www.webpagetest.org/ (5 occurrences)`
- **Risk Attributes:** Confidence: Low
- **Standards:** OWASP Top 10, CWE-497, WASC-13
- **Description:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Affected Instances (5 shown):**
  - `GET https://www.webpagetest.org/` | evidence=`1797509663`
  - `GET https://www.webpagetest.org/` | param=`set-cookie` | evidence=`1797509663`
  - `GET https://www.webpagetest.org/` | param=`set-cookie` | evidence=`1797509664`
  - `GET https://www.webpagetest.org/robots.txt` | param=`set-cookie` | evidence=`1797509664`
  - `GET https://www.webpagetest.org/testlog.php` | evidence=`1797509665`
- **References:** https://cwe.mitre.org/data/definitions/200.html

#### FND-0028 — [LOW] X-Content-Type-Options Header Missing
- **Domain / Scanner:** DAST / OWASP ZAP
- **Rule ID:** `ZAP-10021`
- **Location:** `https://www.webpagetest.org/robots.txt (1 occurrence)`
- **Risk Attributes:** Confidence: Medium
- **Standards:** OWASP Top 10, CWE-693, WASC-15
- **Description:** The Anti-MIME-Sniffing header X-Content-Type-Options was not set to 'nosniff'. This allows older versions of Internet Explorer and Chrome to perform MIME-sniffing on the response body, potentially causing the response body to be interpreted and displayed as a content type other than the declared content type. Current (early 2014) and legacy versions of Firefox will use the declared content type (if one is set), rather than performing MIME-sniffing.
- **Remediation:** Ensure that the application/web server sets the Content-Type header appropriately, and that it sets the X-Content-Type-Options header to 'nosniff' for all web pages.
If possible, ensure that the end user uses a standards-compliant and modern web browser that does not perform MIME-sniffing at all, or that can be directed by the web application/web server to not perform MIME-sniffing.
- **Affected Instances (1 shown):**
  - `GET https://www.webpagetest.org/robots.txt` | param=`x-content-type-options`
- **References:** https://learn.microsoft.com/en-us/previous-versions/windows/internet-explorer/ie-developer/compatibility/gg622941(v=vs.85), https://community.owasp.org/Security_Headers

#### FND-0029 — [INFO] When running containers in Kubernetes, it's important to ensure that they  are properly secured to prevent privilege escalation attacks.  One potential vulnerability is when a c...
- **Domain / Scanner:** SAST / Semgrep
- **Rule ID:** `yaml.kubernetes.security.run-as-non-root.run-as-non-root`
- **Location:** `/src/Installation/sonarqube/sonarqube.yaml:35`
- **Risk Attributes:** Confidence: LOW, Impact: LOW, Likelihood: LOW
- **Standards:** A05:2021 - Security Misconfiguration, A06:2017 - Security Misconfiguration, A02:2025 - Security Misconfiguration, CWE-250: Execution with Unnecessary Privileges, Improper Authorization
- **Description:** When running containers in Kubernetes, it's important to ensure that they  are properly secured to prevent privilege escalation attacks.  One potential vulnerability is when a container is allowed to run  applications as the root user, which could allow an attacker to gain  access to sensitive resources. To mitigate this risk, it's recommended to  add a `securityContext` to the container, with the parameter `runAsNonRoot`  set to `true`. This will ensure that the container runs as a non-root user,  limiting the damage that could be caused by any potential attacks. By  adding a `securityContext` to the container in your Kubernetes pod, you can  help to ensure that your containerized applications are more secure and  less vulnerable to privilege escalation attacks.
- **Remediation:** Review the flagged code path, validate untrusted inputs, and refactor using secure library primitives.
- **Code / Config Snippet:**
```
requires login
```
- **References:** https://kubernetes.io/blog/2016/08/security-best-practices-kubernetes-deployment/, https://kubernetes.io/docs/concepts/policy/pod-security-policy/, https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html#rule-2-set-a-user, https://semgrep.dev/r/yaml.kubernetes.security.run-as-non-root.run-as-non-root

#### FND-0030 — [INFO] When running containers in Kubernetes, it's important to ensure that they  are properly secured to prevent privilege escalation attacks.  One potential vulnerability is when a c...
- **Domain / Scanner:** SAST / Semgrep
- **Rule ID:** `yaml.kubernetes.security.run-as-non-root.run-as-non-root`
- **Location:** `/src/Installation/sonarqube/sonarqube.yaml:87`
- **Risk Attributes:** Confidence: LOW, Impact: LOW, Likelihood: LOW
- **Standards:** A05:2021 - Security Misconfiguration, A06:2017 - Security Misconfiguration, A02:2025 - Security Misconfiguration, CWE-250: Execution with Unnecessary Privileges, Improper Authorization
- **Description:** When running containers in Kubernetes, it's important to ensure that they  are properly secured to prevent privilege escalation attacks.  One potential vulnerability is when a container is allowed to run  applications as the root user, which could allow an attacker to gain  access to sensitive resources. To mitigate this risk, it's recommended to  add a `securityContext` to the container, with the parameter `runAsNonRoot`  set to `true`. This will ensure that the container runs as a non-root user,  limiting the damage that could be caused by any potential attacks. By  adding a `securityContext` to the container in your Kubernetes pod, you can  help to ensure that your containerized applications are more secure and  less vulnerable to privilege escalation attacks.
- **Remediation:** Review the flagged code path, validate untrusted inputs, and refactor using secure library primitives.
- **Code / Config Snippet:**
```
requires login
```
- **References:** https://kubernetes.io/blog/2016/08/security-best-practices-kubernetes-deployment/, https://kubernetes.io/docs/concepts/policy/pod-security-policy/, https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html#rule-2-set-a-user, https://semgrep.dev/r/yaml.kubernetes.security.run-as-non-root.run-as-non-root

#### FND-0031 — [INFO] Loosely Scoped Cookie
- **Domain / Scanner:** DAST / OWASP ZAP
- **Rule ID:** `ZAP-90033`
- **Location:** `https://www.webpagetest.org/ (2 occurrences)`
- **Risk Attributes:** Confidence: Low
- **Standards:** OWASP Top 10, CWE-565, WASC-15
- **Description:** Cookies can be scoped by domain or path. This check is only concerned with domain scope.The domain scope applied to a cookie determines which domains can access it. For example, a cookie can be scoped strictly to a subdomain e.g. www.nottrusted.com, or loosely scoped to a parent domain e.g. nottrusted.com. In the latter case, any subdomain of nottrusted.com can access the cookie. Loosely scoped cookies are common in mega-applications like google.com and live.com. Cookies set from a subdomain like app.foo.bar are transmitted only to that domain by the browser. However, cookies scoped to a parent-level domain may be transmitted to the parent, or any subdomain of the parent.
- **Remediation:** Always scope cookies to a FQDN (Fully Qualified Domain Name).
- **Affected Instances (2 shown):**
  - `GET https://www.webpagetest.org/` | evidence=`Domain=webpagetest.org`
  - `GET https://www.webpagetest.org/robots.txt` | evidence=`Domain=webpagetest.org`
- **References:** https://datatracker.ietf.org/doc/html/rfc6265#section-4.1, https://wstg.owasp.org/v4.1/4-Web_Application_Security_Testing/06-Session_Management_Testing/02-Testing_for_Cookies_Attributes/, https://code.google.com/archive/p/browsersec/wikis/Part2.wiki

#### FND-0032 — [INFO] Modern Web Application
- **Domain / Scanner:** DAST / OWASP ZAP
- **Rule ID:** `ZAP-10109`
- **Location:** `https://www.webpagetest.org/ (4 occurrences)`
- **Risk Attributes:** Confidence: Medium
- **Standards:** OWASP Top 10
- **Description:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Affected Instances (4 shown):**
  - `GET https://www.webpagetest.org/` | evidence=`<script>(function(){window._cf_chl_opt = {cFPWv: 'g',cH: 'CndQpTxzQJayerJ1Hr_hcQpp4qKiZ3O3lXLbxfu0TUfL32LlelcTDl5P2A__ctraa8DvEBlc2XWEpjbjqXbYUbWyWTNy4o24WPlrVl_yXAfEVnZ8iapeRR5vKyVKJwZEJQ',cITimeS: '1797509664',cRay: 'a6b5d8e8ea4b7ef2',cTplC:1,cTplO:0,cTplV:5,cType: 'managed',cUPMDTk:"/?__cf_chl_tk=ClgR-vjqeo3k-JAGPCtvhUfFPo0HzxCgjNpa7plHpv47cWu0wiT_1ZTsA2Z5WoNeu8vi98kpZE6BWiP6jBpsUQ1fi27_9uJn2BXi7JCtRicTifTKNsmfrXT_N8EcXHtX7AwmaIg",cvId: '3',cZone: 'www.webpagetest.org',fa:"/?__cf_chl_f_tk=ClgR-vjqeo3k-JAGPCtvhUfFPo0HzxCgjNpa7plHpv47cWu0wiT_1ZTsA2Z5WoNeu8vi98kpZE6BWiP6jBpsUQ1fi27_9uJn2BXi7JCtRicTifTKNsmfrXT_N8EcXHtX7AwmaIg",md: 'CrD9Dyx_RCqVEpYaHDlB5SCov6oXCfi7ODrSlEezkp4_hUieQ5isXOz1ZZl-ejY54h8KeMzHBlsyWxlDFlKcaWPofS87r3nIz9YOFLV1tzUHI1qGXR58wlQLrQtJGXDO31LflLy_fpKlEigVV9v-QGM3FrpVhVhL8-3V-xrBVH87V4QeN5fWGLFCOSUEULn4epbIoa9ypftHL_zftRD0NEc0vStZOKEwKY-WxnLKmB0NKiwTEttz_A9pMe4IIy2Ibe1HpuRTo-RxnUU-vv-Aszdmt5dFreVO0Y5R2VI-IO_ADRWTkJrKBOBYP6oRYqeo1tCK7maYXx1OB174aNkY8W-P40RWIf1cHgIPUZVPOadOkID0sAWSObSZWC0t5fmzTSxBl2wzMl6qvcrFwDgcB3OQYOgMByNPEA5V0Q47k7JIfYWx9AnhJvRNkq4RIQC7ZgbJWTY_tE_n3jfzI72KHElDfa_hXarggbdl8WDFqAjhIeArOLXcmLsHGiDpYs8JGuX69zCfeUGD3r6tOyvL2Lz4z5NpW0tJWvUwrVxZ8I8UrZjaxaa75FJIpP0teMBAwVBGoujHQNQwAJFfWbHQ6rmmxMcuY1XkVDJj3akpOy-zY3QaXhIySp6KiHs',mdrd: 'ChgQ33YmoMmkB_Icpdlaa1JdWk23Io1U8dfd_Wr31iupb9zLizE1iFH4Vp_G6sSqAAhVsQ0Zv78Qbybv-5FOxKEGu06FFMywdYfRexHJlIaQ1Z2eYaBkPuCHvzKT6nSPURR4WQwJgCVJLCOfcscHI_tUdVGQ4h8BADBvyWOHzEP1AAcltvbXmVGMsFYAobk9BOinxeUPY3tP0RxMt_B5Q72wK1Db7tS-7As1io6z',};var a = document.createElement('script');a.src = '/cdn-cgi/challenge-platform/h/g/orchestrate/chl_page/v1?ray=a6b5d8e8ea4b7ef2';window._cf_chl_opt.cOgUHash = location.hash === '' && location.href.indexOf('#') !== -1 ? '#' : location.hash;window._cf_chl_opt.cOgUQuery = location.search === '' && location.href.slice(0, location.href.length - window._cf_chl_opt.cOgUHash.length).indexOf('?') !== -1 ? '?' : location.search;if (window.history && window.history.replaceState) {var ogU = location.pathname + window._cf_chl_opt.cOgUQuery + window._cf_chl_opt.cOgUHash;history.replaceState(null, null,"/?__cf_chl_rt_tk=ClgR-vjqeo3k-JAGPCtvhUfFPo0HzxCgjNpa7plHpv47cWu0wiT_1ZTsA2Z5WoNeu8vi98kpZE6BWiP6jBpsUQ1fi27_9uJn2BXi7JCtRicTifTKNsmfrXT_N8EcXHtX7AwmaIg"+ window._cf_chl_opt.cOgUHash);a.onload = function() {history.replaceState(null, null, ogU);}}document.getElementsByTagName('head')[0].appendChild(a);}());</script>`
  - `GET https://www.webpagetest.org/` | evidence=`<script>(function(){window._cf_chl_opt = {cFPWv: 'g',cH: 'CuudU_COJPZoYKDs7b4vakmXHKC-WhC3bvP4vx7eYoM5--H1RZ4qFm8KGCa80hzymzKgeh-1jLjViQRotAuwco_IVnVQaz0htZ51vJhuSSXPaPPnzZPHPfoNiZ_Fhjw3pw',cITimeS: '1797509663',cRay: 'a6b5d8e63d65cebc',cTplC:1,cTplO:0,cTplV:5,cType: 'managed',cUPMDTk:"/?__cf_chl_tk=CtmuWpwooAdySDzOFnIX4pnhmVJiwSwSUci7KJvI_6Mu5WoY61mkCCopPi-jrSiMuAHALe-6-D6rwcG3gdHQBeL1s6Dr5qRgr7TOqJelEY2J2Iygq6sYUwpyZ2D6_1fv5k6j90IGBZwaPgA-peGlGJY7EK9vf9s",cvId: '3',cZone: 'www.webpagetest.org',fa:"/?__cf_chl_f_tk=CtmuWpwooAdySDzOFnIX4pnhmVJiwSwSUci7KJvI_6Mu5WoY61mkCCopPi-jrSiMuAHALe-6-D6rwcG3gdHQBeL1s6Dr5qRgr7TOqJelEY2J2Iygq6sYUwpyZ2D6_1fv5k6j90IGBZwaPgA-peGlGJY7EK9vf9s",md: 'CmaUxzq6aE600hXlNk1ShONp8MRmVgbsjOFHZZHGjQn4Qb4JUrZ3-_dE-h0fcdOftLiZGNwXFwUpMKGKkXs7Zc3yR6gIbimGyNwG806abtOtyzeNpklGCkzz-PR0N7PdwmTloJ8TyciWwKnNTzu5EEoOYEeQgrFfaHsA6kuflaaUrxgnbl0j7ITJDOzl41R6TR39Op37HuhfohWP-_4TssOzGUK9xk-BDws-ecJo8Hq2fauMg8xRaDp4UPpXZLahtuYrGeOEPNhawWrxKHbua7Gd3E0SGTxGJkeH3EVGiNYiELiVBYJtfqeLE2a35azHN2xVWW_MriphM4fQbvu0dVIIWEazKeVQYVuhamrk3_fOqbKyqwZuSkYbKhbFiVqrrDIZEnoI0iN8jybNa2mZuIOtN0NmNur2wO6f92SqvArE6MibPBBW8sD4dgH1uEroE07mpGaTh_MKKCsF8aN1aujR9KCTtXpLhbALYxLoo9mk5RC-BlW8lNW42wX1FbRYDYHBohxlvofOYBjclVLo-jBBwnRsw1cZhE0lcjWiOjJG_i5rwyrg1vW2CjUlmCKWRbjRCVMTXkZ9LxBaFLZPEVUBP-7Ld3X2henVMh8P7m2n18MvU9-4b_mKA7HBzVif1_CYhi_nvo7webItB52gE-vW1yI',mdrd: 'Cq3nNsk6AtLTUJSfZTLq1v062SKrNRmMDz5iIACsrs4M8xe2pO9JYKbJm0R1Xrh4-JA_eVF-C4MWSw8x_6OErZ8KAcueWt6Mhvu5_aQqkU5Vul3HPOPgCqvy3i6yM-2mMfZujsiOhMy-NaTa8ib_T2DKRa0Lo2Qc6g_xkCHSiB-mWpK0Oun9a1nSDxH94iFiulTtZcEwy3YxLZ0_7xB7tltxRYzGhUsEeP_kgEnYDnKXItMJnJKk1DjPdBQkO8tP1cZQWckqhAFM8KnvZkHd0Gn0hvmwx1Fwnn_axI1Zm9pXRJFzmKLbsCXrN-a_g6xSlEOqBl74V4I6rdcqXI1eMNYdC1n5xLtN7evgwsqKqb12YKc7MBSzSeIQ8VKL',};var a = document.createElement('script');a.src = '/cdn-cgi/challenge-platform/h/g/orchestrate/chl_page/v1?ray=a6b5d8e63d65cebc';window._cf_chl_opt.cOgUHash = location.hash === '' && location.href.indexOf('#') !== -1 ? '#' : location.hash;window._cf_chl_opt.cOgUQuery = location.search === '' && location.href.slice(0, location.href.length - window._cf_chl_opt.cOgUHash.length).indexOf('?') !== -1 ? '?' : location.search;if (window.history && window.history.replaceState) {var ogU = location.pathname + window._cf_chl_opt.cOgUQuery + window._cf_chl_opt.cOgUHash;history.replaceState(null, null,"/?__cf_chl_rt_tk=CtmuWpwooAdySDzOFnIX4pnhmVJiwSwSUci7KJvI_6Mu5WoY61mkCCopPi-jrSiMuAHALe-6-D6rwcG3gdHQBeL1s6Dr5qRgr7TOqJelEY2J2Iygq6sYUwpyZ2D6_1fv5k6j90IGBZwaPgA-peGlGJY7EK9vf9s"+ window._cf_chl_opt.cOgUHash);a.onload = function() {history.replaceState(null, null, ogU);}}document.getElementsByTagName('head')[0].appendChild(a);}());</script>`
  - `GET https://www.webpagetest.org/testlog.php` | evidence=`<script>(function(){window._cf_chl_opt = {cFPWv: 'g',cH: 'CnUeAlEe0OK0KOwkg5uryaLVLEOShqUjVbrhyWBsJBvjDqPQwOMXcb25p9PQK4ai_4lj46DWUgldjgU7wjCslSnuVpGMZMMQKiNDIg-fO3qCGrHtqn7Q1C-HCbeKV-ngKg',cITimeS: '1797509665',cRay: 'a6b5d8f03d507f44',cTplC:1,cTplO:0,cTplV:5,cType: 'managed',cUPMDTk:"/testlog.php?__cf_chl_tk=CiOjLRYThDMfewJUw47Sq8BuXMmtHtlQWjzAH_u0bykgl4f-VCWq18XdRAhzEnLcB4FYLwaeGLn-QHlGLlzMKPdIAtcoxFJLNlPfyssU3kjuBu0VFTb9W65HTmXW3mtxAj-yV4E",cvId: '3',cZone: 'www.webpagetest.org',fa:"/testlog.php?__cf_chl_f_tk=CiOjLRYThDMfewJUw47Sq8BuXMmtHtlQWjzAH_u0bykgl4f-VCWq18XdRAhzEnLcB4FYLwaeGLn-QHlGLlzMKPdIAtcoxFJLNlPfyssU3kjuBu0VFTb9W65HTmXW3mtxAj-yV4E",md: 'CgkLM_6eYf0rOfufy8NF_dg2-YHoVPex69EH8VTHMbewWpCJkoPJ0VYqJQ9adfqDmFz2fc9_qezN7HUo3wMcOC0nUYvAjC3N4BMum1YwxdiHqEBXFOvrIadsvf1cNweAfTmANe58zdZiBp_tfKZV0csQjFoJAmE5TWFeL9HiZSWExOHsEM7v0ftLUHVAjNsQgUizuc0kNtD7AzTTDQox-xqjofqb9EvzBfQZCLwLc4qXgSuBYDctSYPusT7o1RTrUkHVY-KZCps4NDlWscpZVfkFoGjR8tIY8HvRM1lo3qvAxCzimkgp1bAXbHeJYzFE5d251fs8eflve0AkJUi4KXLYHV6rt_wLOA9JPphU9zAtpgNVDBgBoHGoCazHXzb2ZeIQPWgNCPoJx_57Qdsggg-liEwrhvkmpqAUzpLd38vdvnKld8nVWkJD0OuIDAg42B5iL8sG8ruFdMv7XvTHTaSGNen27sBct5-ZPfBl_yU-t1p-BwB7WNyfsusA0CNEiRQVoqQZEsBPGdUROZOOaBj-eixdPC3rQLV3ervK1xsuh99xF9nmY76DgFboKaE5rttexQ1g07MEtsnr0MHlIj-_3acIiul5f_2rmSrWiGDoZTTcnsWjpm4L5Fa63-RUws5QrmJs5Mw',mdrd: 'CngspvE6T99l5YewWL8HhyehLofoneWNO8_c7zhOLojgsAIACYHe0xLKna_uk674SLTFsJDh1wiFxPhE_84_KBwy8W9i8Opqaip_K02P_pNNnLZkv4eS0TiBmAhFhhqTDWKyl6YNwNHBTOfL9f1uINMeiZZBhW6uklq0y8SJ8nnifGd9bMKV9fEqRzhL4TYIOWHPPPli9w7eYxwE7Lbqqwsvzq_yJbdz2WvGETSK9tvE3n4zVKYgwH-qqEDZouHCowpnBnM18GQoNTSFjmW1fBPiOspWTXcEH8mJCmGSSm5uhBPA8nn7pxeNvg',};var a = document.createElement('script');a.src = '/cdn-cgi/challenge-platform/h/g/orchestrate/chl_page/v1?ray=a6b5d8f03d507f44';window._cf_chl_opt.cOgUHash = location.hash === '' && location.href.indexOf('#') !== -1 ? '#' : location.hash;window._cf_chl_opt.cOgUQuery = location.search === '' && location.href.slice(0, location.href.length - window._cf_chl_opt.cOgUHash.length).indexOf('?') !== -1 ? '?' : location.search;if (window.history && window.history.replaceState) {var ogU = location.pathname + window._cf_chl_opt.cOgUQuery + window._cf_chl_opt.cOgUHash;history.replaceState(null, null,"/testlog.php?__cf_chl_rt_tk=CiOjLRYThDMfewJUw47Sq8BuXMmtHtlQWjzAH_u0bykgl4f-VCWq18XdRAhzEnLcB4FYLwaeGLn-QHlGLlzMKPdIAtcoxFJLNlPfyssU3kjuBu0VFTb9W65HTmXW3mtxAj-yV4E"+ window._cf_chl_opt.cOgUHash);a.onload = function() {history.replaceState(null, null, ogU);}}document.getElementsByTagName('head')[0].appendChild(a);}());</script>`
  - `GET https://www.webpagetest.org/work/` | evidence=`<script>(function(){function c(){var b=a.contentDocument||(a.contentWindow&&a.contentWindow.document);if(b){var d=b.createElement('script');d.innerHTML="window.__CF$cv$params={r:'a6b5d8f08ae07ed6',t:'MTc5NzUwOTY2NQ=='};var l=window.parent.location,o;try{o=new URL(l.origin).origin}catch(e){try{o=new URL(new URL(l.href).origin).origin}catch(e){o=''}}var u='/cdn-cgi/challenge-platform/scripts/jsd/main.js?ray=a6b5d8f08ae07ed6',a=document.createElement('script');a.src=o?new URL(u,o).href:u;document.getElementsByTagName('head')[0].appendChild(a);";b.getElementsByTagName('head')[0].appendChild(d)}}if(document.body){var a=document.createElement('iframe');a.height=1;a.width=1;a.style.position='absolute';a.style.top=0;a.style.left=0;a.style.border='none';a.style.visibility='hidden';document.body.appendChild(a);if('loading'!==document.readyState)c();else if(window.addEventListener)document.addEventListener('DOMContentLoaded',c);else{var e=document.onreadystatechange||function(){};document.onreadystatechange=function(b){e(b);'loading'!==document.readyState&&(document.onreadystatechange=e,c())}}}})();</script>`

#### FND-0033 — [INFO] Non-Storable Content
- **Domain / Scanner:** DAST / OWASP ZAP
- **Rule ID:** `ZAP-10049`
- **Location:** `https://www.webpagetest.org/ (5 occurrences)`
- **Risk Attributes:** Confidence: Medium
- **Standards:** OWASP Top 10, CWE-524, WASC-13
- **Description:** The response contents are not storable by caching components such as proxy servers. If the response does not contain sensitive, personal or user-specific information, it may benefit from being stored and cached, to improve performance.
- **Remediation:** The content may be marked as storable by ensuring that the following conditions are satisfied:
The request method must be understood by the cache and defined as being cacheable ("GET", "HEAD", and "POST" are currently defined as cacheable)
The response status code must be understood by the cache (one of the 1XX, 2XX, 3XX, 4XX, or 5XX response classes are generally understood)
The "no-store" cache directive must not appear in the request or response header fields
For caching by "shared" caches such as "proxy" caches, the "private" response directive must not appear in the response
For caching by "shared" caches such as "proxy" caches, the "Authorization" header field must not appear in the request, unless the response explicitly allows it (using one of the "must-revalidate", "public", or "s-maxage" Cache-Control response directives)
In addition to the conditions above, at least one of the following conditions must also be satisfied by the response:
It must contain an "Expires" header field
It must contain a "max-age" response directive
For "shared" caches such as "proxy" caches, it must contain a "s-maxage" response directive
It must contain a "Cache Control Extension" that allows it to be cached
It must have a status code that is defined as cacheable by default (200, 203, 204, 206, 300, 301, 404, 405, 410, 414, 501).
- **Affected Instances (5 shown):**
  - `GET https://www.webpagetest.org/` | evidence=`403`
  - `GET https://www.webpagetest.org/forums/attachment.php` | evidence=`no-store`
  - `GET https://www.webpagetest.org/forums/calendar.php` | evidence=`no-store`
  - `GET https://www.webpagetest.org/forums/member.php` | evidence=`no-store`
  - `GET https://www.webpagetest.org/forums/memberlist.php` | evidence=`no-store`
- **References:** https://datatracker.ietf.org/doc/html/rfc7234, https://datatracker.ietf.org/doc/html/rfc7231, https://www.w3.org/Protocols/rfc2616/rfc2616-sec13.html

#### FND-0034 — [INFO] Re-examine Cache-control Directives
- **Domain / Scanner:** DAST / OWASP ZAP
- **Rule ID:** `ZAP-10015`
- **Location:** `https://www.webpagetest.org/robots.txt (1 occurrence)`
- **Risk Attributes:** Confidence: Low
- **Standards:** OWASP Top 10, CWE-525, WASC-13
- **Description:** The cache-control header has not been set properly or is missing, allowing the browser and proxies to cache content. For static assets like css, js, or image files this might be intended, however, the resources should be reviewed to ensure that no sensitive content will be cached.
- **Remediation:** For secure content, ensure the cache-control HTTP header is set with "no-cache, no-store, must-revalidate". If an asset should be cached consider setting the directives "public, max-age, immutable".
- **Affected Instances (1 shown):**
  - `GET https://www.webpagetest.org/robots.txt` | param=`cache-control` | evidence=`public, max-age=14400`
- **References:** https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html#web-content-caching, https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Cache-Control, https://grayduck.mn/2021/09/13/cache-control-recommendations/

#### FND-0035 — [INFO] Session Management Response Identified
- **Domain / Scanner:** DAST / OWASP ZAP
- **Rule ID:** `ZAP-10112`
- **Location:** `https://www.webpagetest.org/ (4 occurrences)`
- **Risk Attributes:** Confidence: Medium
- **Standards:** OWASP Top 10
- **Description:** The given response has been identified as containing a session management token. The 'Other Info' field contains a set of header tokens that can be used in the Header Based Session Management Method. If the request is in a context which has a Session Management Method set to "Auto-Detect" then this rule will change the session management to use the tokens identified.
- **Remediation:** This is an informational alert rather than a vulnerability and so there is nothing to fix.
- **Affected Instances (4 shown):**
  - `GET https://www.webpagetest.org/` | param=`__cf_bm` | evidence=`__cf_bm`
  - `GET https://www.webpagetest.org/robots.txt` | param=`__cf_bm` | evidence=`__cf_bm`
  - `GET https://www.webpagetest.org/` | param=`__cf_bm` | evidence=`__cf_bm`
  - `GET https://www.webpagetest.org/robots.txt` | param=`__cf_bm` | evidence=`__cf_bm`
- **References:** https://www.zaproxy.org/docs/desktop/addons/authentication-helper/session-mgmt-id/

#### FND-0036 — [INFO] Storable and Cacheable Content
- **Domain / Scanner:** DAST / OWASP ZAP
- **Rule ID:** `ZAP-10049`
- **Location:** `https://www.webpagetest.org/results/ (2 occurrences)`
- **Risk Attributes:** Confidence: Medium
- **Standards:** OWASP Top 10, CWE-524, WASC-13
- **Description:** The response contents are storable by caching components such as proxy servers, and may be retrieved directly from the cache, rather than from the origin server by the caching servers, in response to similar requests from other users. If the response data is sensitive, personal or user-specific, this may result in sensitive information being leaked. In some cases, this may even result in a user gaining complete control of the session of another user, depending on the configuration of the caching components in use in their environment. This is primarily an issue where "shared" caching servers such as "proxy" caches are configured on the local network. This configuration is typically found in corporate or educational environments, for instance.
- **Remediation:** Validate that the response does not contain sensitive, personal or user-specific information. If it does, consider the use of the following HTTP response headers, to limit, or prevent the content being stored and retrieved from the cache by another user:
Cache-Control: no-cache, no-store, must-revalidate, private
Pragma: no-cache
Expires: 0
This configuration directs both HTTP 1.0 and HTTP 1.1 compliant caching servers to not store the response, and to not retrieve the response (without validation) from the cache, in response to a similar request.
- **Affected Instances (2 shown):**
  - `GET https://www.webpagetest.org/results/`
  - `GET https://www.webpagetest.org/robots.txt` | evidence=`max-age=14400`
- **References:** https://datatracker.ietf.org/doc/html/rfc7234, https://datatracker.ietf.org/doc/html/rfc7231, https://www.w3.org/Protocols/rfc2616/rfc2616-sec13.html
