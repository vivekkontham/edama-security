# Unified DevSecOps Security Report: `vivekapp`

## Scan Overview
- **Scan ID:** `vivekapp-61e62760`
- **Report Version:** 2.0
- **Started (UTC):** 2026-12-17T11:42:04.143486+00:00
- **Completed (UTC):** 2026-12-17T11:46:07.231263+00:00
- **Duration (seconds):** 243.09
- **Risk Rating:** **CRITICAL** (Score: 100/100)
- **Scanners Executed:** SAST, SCA, IAC, CONTAINER, DAST
- **Git Target:** `https://github.com/vivekkontham/Securitywrapper.git` (branch: `main`, commit: `413985f`)
- **Container Target:** `ubuntu:tenacious-20261214.1`
- **Web Target (DAST):** `https://www.webpagetest.org/`

## Severity Summary
| Critical | High | Medium | Low | Info | Total | Risk Score | Rating |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| 0 | 8 | 3 | 7 | 6 | **24** | 100/100 | **CRITICAL** |

## Breakdown by Security Domain
| Domain | Critical | High | Medium | Low | Info | Total |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **CONTAINER** | 0 | 8 | 0 | 0 | 0 | **8** |
| **SAST** | 0 | 0 | 1 | 0 | 0 | **1** |
| **DAST** | 0 | 0 | 2 | 7 | 6 | **15** |

## Scanner Execution & Health Telemetry
| Domain | Tool | Status | Exit Code | Findings | Duration (s) | Version | Notes / Errors |
| :--- | :--- | :--- | :---: | :---: | :---: | :--- | :--- |
| SAST | semgrep | **SUCCEEDED_WITH_FINDINGS** | 0 | 1 | 192.51 | 1.189.0 | OK |
| SCA | trivy-fs | **SUCCEEDED** | 0 | 0 | 196.81 | N/A | OK |
| IAC | checkov | **FAILED** | 2 | 0 | 192.97 | N/A | usage: checkov [-h] [-v] [--support] [-d DIRECTORY] [--add-check]                [-f FILE [FILE ...]] [--skip-path SKIP_PATH]                [--external-chec... |
| CONTAINER | trivy-image | **SUCCEEDED_WITH_FINDINGS** | 0 | 8 | 206.93 | N/A | OK |
| DAST | owasp-zap | **SUCCEEDED_WITH_FINDINGS** | 0 | 15 | 237.45 | 2.17.1 | OK |

## Executive Risk Summary
- Application `vivekapp` completed 4/5 security domain scans with an overall risk rating of CRITICAL (risk score: 100/100).
- Total findings detected: 24 (0 Critical, 8 High, 3 Medium, 7 Low, 6 Info).
- Identified 6 distinct CVEs across dependencies and container layers.
- Mapped weaknesses to 15 distinct CWE categories.
- Scanner warnings/failures occurred in: IAC (checkov). Review Scanner Execution Telemetry for error details.

## Prioritized Remediation Roadmap
1. **[P1 - Urgent] Critical & High Vulnerabilities:** Address 0 critical and 8 high severity issues across code, packages, and web endpoints before production release.
2. **[P1 - Dependency Patching] Software Composition & Container:** Upgrade vulnerable packages with available fixes: stdlib, golang.org/x/net.
3. **[P2 - Runtime & HTTP Hardening] Dynamic Application Security:** Resolve 15 runtime web alerts (security headers, transport/cookie hardening, input validation).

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
| `https://www.webpagetest.org/ (5 occurrences)` | 4 | **MEDIUM** | DAST |
| `/src/backend/main.py:10` | 1 | **MEDIUM** | SAST |
| `https://www.webpagetest.org/ (2 occurrences)` | 2 | **LOW** | DAST |
| `https://www.webpagetest.org/ (4 occurrences)` | 2 | **LOW** | DAST |
| `https://www.webpagetest.org/robots.txt (1 occurrence)` | 2 | **LOW** | DAST |
| `https://www.webpagetest.org/ (1 occurrence)` | 1 | **LOW** | DAST |
| `https://www.webpagetest.org/work/ (1 occurrence)` | 1 | **LOW** | DAST |
| `https://www.webpagetest.org/forums/calendar.php (5 occurrences)` | 1 | **LOW** | DAST |
| `https://www.webpagetest.org/ (3 occurrences)` | 1 | **INFO** | DAST |
| `https://www.webpagetest.org/results/ (2 occurrences)` | 1 | **INFO** | DAST |

## AI Compliance & Remediation Analysis
AI enrichment skipped (set LLM_API_KEY in .env to enable compliance synthesis).

## All Detailed Findings (24 Total)
| ID | Severity | Domain | Scanner | Rule ID | Title | Location |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `FND-0001` | **HIGH** | CONTAINER | Trivy | `CVE-2026-97044` | Conversion of Unicode hostnames to ASCII did not limit the maximum siz ... | `usr/bin/pebble (golang.org/x/net@v0.62.0)` |
| `FND-0002` | **HIGH** | CONTAINER | Trivy | `CVE-2026-97047` | A malicious backend returning a very large number of trailers could ca ... | `usr/bin/pebble (golang.org/x/net@v0.62.0)` |
| `FND-0003` | **HIGH** | CONTAINER | Trivy | `CVE-2026-97044` | Conversion of Unicode hostnames to ASCII did not limit the maximum siz ... | `usr/bin/pebble (stdlib@v1.27.4)` |
| `FND-0004` | **HIGH** | CONTAINER | Trivy | `CVE-2026-97047` | A malicious backend returning a very large number of trailers could ca ... | `usr/bin/pebble (stdlib@v1.27.4)` |
| `FND-0005` | **HIGH** | CONTAINER | Trivy | `CVE-2026-97048` | A maliciously-crafted Content-Type or Content-Disposition header could ... | `usr/bin/pebble (stdlib@v1.27.4)` |
| `FND-0006` | **HIGH** | CONTAINER | Trivy | `CVE-2026-97049` | A Content-Disposition header containing a small field and/or file name ... | `usr/bin/pebble (stdlib@v1.27.4)` |
| `FND-0007` | **HIGH** | CONTAINER | Trivy | `CVE-2026-97050` | When using the ReportErrorsWithLegacySemantics(true) option (always se ... | `usr/bin/pebble (stdlib@v1.27.4)` |
| `FND-0008` | **HIGH** | CONTAINER | Trivy | `CVE-2026-97053` | Under certain circumstances, an HTTPS proxy could observe the content  ... | `usr/bin/pebble (stdlib@v1.27.4)` |
| `FND-0009` | **MEDIUM** | SAST | Semgrep | `python.fastapi.security.wildcard-cors.wildcard-cors` | CORS policy allows any origin (using wildcard '*'). This is insecure and should be avoided. | `/src/backend/main.py:10` |
| `FND-0010` | **MEDIUM** | DAST | OWASP ZAP | `ZAP-10038` | Content Security Policy (CSP) Header Not Set | `https://www.webpagetest.org/ (5 occurrences)` |
| `FND-0011` | **MEDIUM** | DAST | OWASP ZAP | `ZAP-10098` | Cross-Domain Misconfiguration | `https://www.webpagetest.org/ (5 occurrences)` |
| `FND-0012` | **LOW** | DAST | OWASP ZAP | `ZAP-10054` | Cookie with SameSite Attribute None | `https://www.webpagetest.org/ (1 occurrence)` |
| `FND-0013` | **LOW** | DAST | OWASP ZAP | `ZAP-10054` | Cookie without SameSite Attribute | `https://www.webpagetest.org/ (2 occurrences)` |
| `FND-0014` | **LOW** | DAST | OWASP ZAP | `ZAP-10009` | In Page Banner Information Leak | `https://www.webpagetest.org/work/ (1 occurrence)` |
| `FND-0015` | **LOW** | DAST | OWASP ZAP | `ZAP-10063` | Permissions Policy Header Not Set | `https://www.webpagetest.org/forums/calendar.php (5 occurrences)` |
| `FND-0016` | **LOW** | DAST | OWASP ZAP | `ZAP-10035` | Strict-Transport-Security Header Not Set | `https://www.webpagetest.org/ (5 occurrences)` |
| `FND-0017` | **LOW** | DAST | OWASP ZAP | `ZAP-10096` | Timestamp Disclosure - Unix | `https://www.webpagetest.org/ (4 occurrences)` |
| `FND-0018` | **LOW** | DAST | OWASP ZAP | `ZAP-10021` | X-Content-Type-Options Header Missing | `https://www.webpagetest.org/robots.txt (1 occurrence)` |
| `FND-0019` | **INFO** | DAST | OWASP ZAP | `ZAP-90033` | Loosely Scoped Cookie | `https://www.webpagetest.org/ (2 occurrences)` |
| `FND-0020` | **INFO** | DAST | OWASP ZAP | `ZAP-10109` | Modern Web Application | `https://www.webpagetest.org/ (4 occurrences)` |
| `FND-0021` | **INFO** | DAST | OWASP ZAP | `ZAP-10049` | Non-Storable Content | `https://www.webpagetest.org/ (5 occurrences)` |
| `FND-0022` | **INFO** | DAST | OWASP ZAP | `ZAP-10015` | Re-examine Cache-control Directives | `https://www.webpagetest.org/robots.txt (1 occurrence)` |
| `FND-0023` | **INFO** | DAST | OWASP ZAP | `ZAP-10112` | Session Management Response Identified | `https://www.webpagetest.org/ (3 occurrences)` |
| `FND-0024` | **INFO** | DAST | OWASP ZAP | `ZAP-10049` | Storable and Cacheable Content | `https://www.webpagetest.org/results/ (2 occurrences)` |

### Full Finding Specifications

#### FND-0001 — [HIGH] Conversion of Unicode hostnames to ASCII did not limit the maximum siz ...
- **Domain / Scanner:** CONTAINER / Trivy
- **Rule ID:** `CVE-2026-97044`
- **Location:** `usr/bin/pebble (golang.org/x/net@v0.62.0)`
- **Package:** `golang.org/x/net` | Installed: `v0.62.0` | Fixed: `0.64.0` | Ecosystem: `gobinary`
- **Standards:** CVE:CVE-2026-97044, CWE-770
- **Description:** Conversion of Unicode hostnames to ASCII did not limit the maximum size of DNS labels, resulting in potential excessive CPU consumption while processing a long, invalid hostname. IDNA processing now checks the length of labels for validity before conversion.
- **Remediation:** Upgrade `golang.org/x/net` from `v0.62.0` to `0.64.0`.
- **References:** https://avd.aquasec.com/nvd/cve-2026-97044, https://advisory.echohq.com/cve/CVE-2026-97044, https://go.dev/cl/851666, https://go.dev/cl/851765, https://go.dev/cl/868821, https://go.dev/cl/868822, https://go.dev/issue/82374, https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI

#### FND-0002 — [HIGH] A malicious backend returning a very large number of trailers could ca ...
- **Domain / Scanner:** CONTAINER / Trivy
- **Rule ID:** `CVE-2026-97047`
- **Location:** `usr/bin/pebble (golang.org/x/net@v0.62.0)`
- **Package:** `golang.org/x/net` | Installed: `v0.62.0` | Fixed: `0.64.0` | Ecosystem: `gobinary`
- **Standards:** CVE:CVE-2026-97047, CWE-407
- **Description:** A malicious backend returning a very large number of trailers could cause excessive consumption in ReverseProxy, due to inefficient trailer deduplication in the net/http server. The server now handles deduplication of large numbers of trailers more efficiently.
- **Remediation:** Upgrade `golang.org/x/net` from `v0.62.0` to `0.64.0`.
- **References:** https://avd.aquasec.com/nvd/cve-2026-97047, https://advisory.echohq.com/cve/CVE-2026-97047, https://go.dev/cl/862201, https://go.dev/cl/868107, https://go.dev/cl/868481, https://go.dev/cl/868821, https://go.dev/issue/82948, https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI

#### FND-0003 — [HIGH] Conversion of Unicode hostnames to ASCII did not limit the maximum siz ...
- **Domain / Scanner:** CONTAINER / Trivy
- **Rule ID:** `CVE-2026-97044`
- **Location:** `usr/bin/pebble (stdlib@v1.27.4)`
- **Package:** `stdlib` | Installed: `v1.27.4` | Fixed: `1.26.12, 1.27.5` | Ecosystem: `gobinary`
- **Standards:** CVE:CVE-2026-97044, CWE-770
- **Description:** Conversion of Unicode hostnames to ASCII did not limit the maximum size of DNS labels, resulting in potential excessive CPU consumption while processing a long, invalid hostname. IDNA processing now checks the length of labels for validity before conversion.
- **Remediation:** Upgrade `stdlib` from `v1.27.4` to `1.26.12, 1.27.5`.
- **References:** https://avd.aquasec.com/nvd/cve-2026-97044, https://advisory.echohq.com/cve/CVE-2026-97044, https://go.dev/cl/851666, https://go.dev/cl/851765, https://go.dev/cl/868821, https://go.dev/cl/868822, https://go.dev/issue/82374, https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI

#### FND-0004 — [HIGH] A malicious backend returning a very large number of trailers could ca ...
- **Domain / Scanner:** CONTAINER / Trivy
- **Rule ID:** `CVE-2026-97047`
- **Location:** `usr/bin/pebble (stdlib@v1.27.4)`
- **Package:** `stdlib` | Installed: `v1.27.4` | Fixed: `1.26.12, 1.27.5` | Ecosystem: `gobinary`
- **Standards:** CVE:CVE-2026-97047, CWE-407
- **Description:** A malicious backend returning a very large number of trailers could cause excessive consumption in ReverseProxy, due to inefficient trailer deduplication in the net/http server. The server now handles deduplication of large numbers of trailers more efficiently.
- **Remediation:** Upgrade `stdlib` from `v1.27.4` to `1.26.12, 1.27.5`.
- **References:** https://avd.aquasec.com/nvd/cve-2026-97047, https://advisory.echohq.com/cve/CVE-2026-97047, https://go.dev/cl/862201, https://go.dev/cl/868107, https://go.dev/cl/868481, https://go.dev/cl/868821, https://go.dev/issue/82948, https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI

#### FND-0005 — [HIGH] A maliciously-crafted Content-Type or Content-Disposition header could ...
- **Domain / Scanner:** CONTAINER / Trivy
- **Rule ID:** `CVE-2026-97048`
- **Location:** `usr/bin/pebble (stdlib@v1.27.4)`
- **Package:** `stdlib` | Installed: `v1.27.4` | Fixed: `1.26.12, 1.27.5` | Ecosystem: `gobinary`
- **Standards:** CVE:CVE-2026-97048, CWE-1325
- **Description:** A maliciously-crafted Content-Type or Content-Disposition header could cause excessive allocations in parsing, by including large numbers of unused RFC 2231 continuation parameters. This affects net/http.Request form parsing, net/http/httputil.ReverseProxy, and mime/multipart.Reader.
- **Remediation:** Upgrade `stdlib` from `v1.27.4` to `1.26.12, 1.27.5`.
- **References:** https://avd.aquasec.com/nvd/cve-2026-97048, https://go.dev/cl/870223, https://go.dev/issue/83243, https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI, https://linux.oracle.com/cve/CVE-2026-97048.html, https://linux.oracle.com/errata/ELSA-2026-115888.html, https://pkg.go.dev/vuln/GO-2026-7037

#### FND-0006 — [HIGH] A Content-Disposition header containing a small field and/or file name ...
- **Domain / Scanner:** CONTAINER / Trivy
- **Rule ID:** `CVE-2026-97049`
- **Location:** `usr/bin/pebble (stdlib@v1.27.4)`
- **Package:** `stdlib` | Installed: `v1.27.4` | Fixed: `1.26.12, 1.27.5` | Ecosystem: `gobinary`
- **Standards:** CVE:CVE-2026-97049, CWE-401
- **Description:** A Content-Disposition header containing a small field and/or file name in a long header value (filled with spaces or other parameters) pinned the entire header in memory while only counting the field and file name against parsing limits.
- **Remediation:** Upgrade `stdlib` from `v1.27.4` to `1.26.12, 1.27.5`.
- **References:** https://avd.aquasec.com/nvd/cve-2026-97049, https://go.dev/cl/870224, https://go.dev/issue/83244, https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI, https://linux.oracle.com/cve/CVE-2026-97049.html, https://linux.oracle.com/errata/ELSA-2026-115888.html, https://pkg.go.dev/vuln/GO-2026-7039

#### FND-0007 — [HIGH] When using the ReportErrorsWithLegacySemantics(true) option (always se ...
- **Domain / Scanner:** CONTAINER / Trivy
- **Rule ID:** `CVE-2026-97050`
- **Location:** `usr/bin/pebble (stdlib@v1.27.4)`
- **Package:** `stdlib` | Installed: `v1.27.4` | Fixed: `1.27.5` | Ecosystem: `gobinary`
- **Standards:** CVE:CVE-2026-97050, CWE-405
- **Description:** When using the ReportErrorsWithLegacySemantics(true) option (always set by encoding/json, off by default in encoding/json/v2), a malicious input could cause decoding to construct a large number of error values, leading to CPU and/or memory consumption disproportionate to the input size.
- **Remediation:** Upgrade `stdlib` from `v1.27.4` to `1.27.5`.
- **References:** https://avd.aquasec.com/nvd/cve-2026-97050, https://go.dev/cl/870225, https://go.dev/cl/871243, https://go.dev/issue/83251, https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI, https://linux.oracle.com/cve/CVE-2026-97050.html, https://linux.oracle.com/errata/ELSA-2026-115888.html, https://pkg.go.dev/vuln/GO-2026-7038

#### FND-0008 — [HIGH] Under certain circumstances, an HTTPS proxy could observe the content  ...
- **Domain / Scanner:** CONTAINER / Trivy
- **Rule ID:** `CVE-2026-97053`
- **Location:** `usr/bin/pebble (stdlib@v1.27.4)`
- **Package:** `stdlib` | Installed: `v1.27.4` | Fixed: `1.26.12, 1.27.5` | Ecosystem: `gobinary`
- **Standards:** CVE:CVE-2026-97053, CWE-923
- **Description:** Under certain circumstances, an HTTPS proxy could observe the content of HTTPS requests sent by a net/http client. If the client is configured to use an https:// proxy, and the client sends an unencrypted HTTP request to some target host via the proxy, the encrypted connection to the proxy was improperly placed in the client connection pool under the address of the target host. A subsequent encrypted HTTPS request to that target would then be sent directly to the proxy.
- **Remediation:** Upgrade `stdlib` from `v1.27.4` to `1.26.12, 1.27.5`.
- **References:** https://avd.aquasec.com/nvd/cve-2026-97053, https://go.dev/cl/865664, https://go.dev/cl/865947, https://go.dev/cl/867325, https://go.dev/issue/83349, https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI, https://linux.oracle.com/cve/CVE-2026-97053.html, https://linux.oracle.com/errata/ELSA-2026-115888.html

#### FND-0009 — [MEDIUM] CORS policy allows any origin (using wildcard '*'). This is insecure and should be avoided.
- **Domain / Scanner:** SAST / Semgrep
- **Rule ID:** `python.fastapi.security.wildcard-cors.wildcard-cors`
- **Location:** `/src/backend/main.py:10`
- **Risk Attributes:** Confidence: MEDIUM, Impact: LOW, Likelihood: HIGH
- **Standards:** A05:2021 - Security Misconfiguration, A02:2025 - Security Misconfiguration, CWE-942: Permissive Cross-domain Policy with Untrusted Domains, Configuration
- **Description:** CORS policy allows any origin (using wildcard '*'). This is insecure and should be avoided.
- **Remediation:** Review the flagged code path, validate untrusted inputs, and refactor using secure library primitives.
- **Code / Config Snippet:**
```
requires login
```
- **References:** https://owasp.org/Top10/A05_2021-Security_Misconfiguration, https://cwe.mitre.org/data/definitions/942.html, https://semgrep.dev/r/python.fastapi.security.wildcard-cors.wildcard-cors

#### FND-0010 — [MEDIUM] Content Security Policy (CSP) Header Not Set
- **Domain / Scanner:** DAST / OWASP ZAP
- **Rule ID:** `ZAP-10038`
- **Location:** `https://www.webpagetest.org/ (5 occurrences)`
- **Risk Attributes:** Confidence: High
- **Standards:** OWASP Top 10, CWE-693, WASC-15
- **Description:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Affected Instances (5 shown):**
  - `GET https://www.webpagetest.org/`
  - `GET https://www.webpagetest.org/forums/calendar.php`
  - `GET https://www.webpagetest.org/forums/memberlist.php`
  - `GET https://www.webpagetest.org/result/`
  - `GET https://www.webpagetest.org/sitemap.xml`
- **References:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP, https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html, https://www.w3.org/TR/CSP/, https://w3c.github.io/webappsec-csp/, https://web.dev/articles/csp, https://caniuse.com/#feat=contentsecuritypolicy, https://content-security-policy.com/

#### FND-0011 — [MEDIUM] Cross-Domain Misconfiguration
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
  - `GET https://www.webpagetest.org/forums/calendar.php` | evidence=`Access-Control-Allow-Origin: *`
  - `GET https://www.webpagetest.org/forums/memberlist.php` | evidence=`Access-Control-Allow-Origin: *`
  - `GET https://www.webpagetest.org/result/` | evidence=`Access-Control-Allow-Origin: *`
  - `GET https://www.webpagetest.org/sitemap.xml` | evidence=`Access-Control-Allow-Origin: *`
- **References:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

#### FND-0012 — [LOW] Cookie with SameSite Attribute None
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

#### FND-0013 — [LOW] Cookie without SameSite Attribute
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

#### FND-0014 — [LOW] In Page Banner Information Leak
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

#### FND-0015 — [LOW] Permissions Policy Header Not Set
- **Domain / Scanner:** DAST / OWASP ZAP
- **Rule ID:** `ZAP-10063`
- **Location:** `https://www.webpagetest.org/forums/calendar.php (5 occurrences)`
- **Risk Attributes:** Confidence: Medium
- **Standards:** OWASP Top 10, CWE-693, WASC-15
- **Description:** Permissions Policy Header is an added layer of security that helps to restrict from unauthorized access or usage of browser/client features by web resources. This policy ensures the user privacy by limiting or specifying the features of the browsers can be used by the web resources. Permissions Policy provides a set of standard HTTP headers that allow website owners to limit which features of browsers can be used by the page such as camera, microphone, location, full screen etc.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Permissions-Policy header.
- **Affected Instances (5 shown):**
  - `GET https://www.webpagetest.org/forums/calendar.php`
  - `GET https://www.webpagetest.org/forums/memberlist.php`
  - `GET https://www.webpagetest.org/forums/misc.php`
  - `GET https://www.webpagetest.org/sitemap.xml`
  - `GET https://www.webpagetest.org/testlog/`
- **References:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Permissions-Policy, https://developer.chrome.com/blog/feature-policy/, https://scotthelme.co.uk/a-new-security-header-feature-policy/, https://w3c.github.io/webappsec-feature-policy/, https://www.smashingmagazine.com/2018/12/feature-policy/

#### FND-0016 — [LOW] Strict-Transport-Security Header Not Set
- **Domain / Scanner:** DAST / OWASP ZAP
- **Rule ID:** `ZAP-10035`
- **Location:** `https://www.webpagetest.org/ (5 occurrences)`
- **Risk Attributes:** Confidence: High
- **Standards:** OWASP Top 10, CWE-319, WASC-15
- **Description:** HTTP Strict Transport Security (HSTS) is a web security policy mechanism whereby a web server declares that complying user agents (such as a web browser) are to interact with it using only secure HTTPS connections (i.e. HTTP layered over TLS/SSL). HSTS is an IETF standards track protocol and is specified in RFC 6797.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to enforce Strict-Transport-Security.
- **Affected Instances (5 shown):**
  - `GET https://www.webpagetest.org/`
  - `GET https://www.webpagetest.org/forums/calendar.php`
  - `GET https://www.webpagetest.org/forums/memberlist.php`
  - `GET https://www.webpagetest.org/robots.txt`
  - `GET https://www.webpagetest.org/sitemap.xml`
- **References:** https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Strict_Transport_Security_Cheat_Sheet.html, https://community.owasp.org/Security_Headers, https://en.wikipedia.org/wiki/HTTP_Strict_Transport_Security, https://caniuse.com/stricttransportsecurity, https://datatracker.ietf.org/doc/html/rfc6797

#### FND-0017 — [LOW] Timestamp Disclosure - Unix
- **Domain / Scanner:** DAST / OWASP ZAP
- **Rule ID:** `ZAP-10096`
- **Location:** `https://www.webpagetest.org/ (4 occurrences)`
- **Risk Attributes:** Confidence: Low
- **Standards:** OWASP Top 10, CWE-497, WASC-13
- **Description:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Affected Instances (4 shown):**
  - `GET https://www.webpagetest.org/` | evidence=`1797507928`
  - `GET https://www.webpagetest.org/` | param=`set-cookie` | evidence=`1797507928`
  - `GET https://www.webpagetest.org/robots.txt` | param=`set-cookie` | evidence=`1797507928`
  - `GET https://www.webpagetest.org/testlog.php` | evidence=`1797507930`
- **References:** https://cwe.mitre.org/data/definitions/200.html

#### FND-0018 — [LOW] X-Content-Type-Options Header Missing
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

#### FND-0019 — [INFO] Loosely Scoped Cookie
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

#### FND-0020 — [INFO] Modern Web Application
- **Domain / Scanner:** DAST / OWASP ZAP
- **Rule ID:** `ZAP-10109`
- **Location:** `https://www.webpagetest.org/ (4 occurrences)`
- **Risk Attributes:** Confidence: Medium
- **Standards:** OWASP Top 10
- **Description:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Affected Instances (4 shown):**
  - `GET https://www.webpagetest.org/` | evidence=`<script>(function(){window._cf_chl_opt = {cFPWv: 'g',cH: 'CitewRvqcGZ1FY3PmERJUcxzJhr8nOaIayxWJyhmXDFZkzkLDbqJJe-mHolq9V2Qve5pqLUL3sBm0F5yxdO2jjbfLCay-Jo206olheTqRz8aHJnAcbiFneB2TKq5qK6R6Q',cITimeS: '1797507928',cRay: 'a6b5ae8bf99024f5',cTplC:1,cTplO:0,cTplV:5,cType: 'managed',cUPMDTk:"/?__cf_chl_tk=Chhx33ukiOk4qr6Ue3nQq0rokE9jONDpIzTBpVYX5hrlJbUofch0GMYLN7gH3IWY2bvNqowKS8T7dng1u8vpHC6XIEjW1mipF0xuZub_K_5dZpjycj3OmgHqLtaDsmckRG7H82w",cvId: '3',cZone: 'www.webpagetest.org',fa:"/?__cf_chl_f_tk=Chhx33ukiOk4qr6Ue3nQq0rokE9jONDpIzTBpVYX5hrlJbUofch0GMYLN7gH3IWY2bvNqowKS8T7dng1u8vpHC6XIEjW1mipF0xuZub_K_5dZpjycj3OmgHqLtaDsmckRG7H82w",md: 'Ct7rxdquCTeLeG7FdierJczx33fBDG96gbJkCfFLVTquz9giawpzsg8tmaH2XQe0LttcwMZGehTtzZM0tY2mPygrAKqbQPmzo4_1zCgKVf8YdvDez1A-bUbnxYT8Mor3k1fQykeGvQ4bGxUWuYqHo2kbXcjQveSVzUcDIYxr7ZXJv2oUWakwpm99dm0QSDLzJGOyT59cV25xjq1j3blzMpe-HxuE4yM0p0bFsSEtPmf1A2x0gsr4gmhhWZ0seJ_JBVUCfNg2KS9OG2j1xgVKLqBCTYN1KDea7Nknka_saA_G2Ghy5AjGpt1RqX44ywI1ob3zPyiAVnmLc9AfLqu4TeMx1aWXFavgIdG319547m1ziAZqh9E4J6Lyss1lylb1Kt9bVulbiQBA-1-U6d0C9NYB9Jv1ILI6oud3PdJqnCUja8EaoIcxzLri5wZNGlypWOBYiOYYRA_KlkhpJ4OKKeUq9SVvshCyHB0XJahj8fVyxLXKskPWR0Stdl0kH8Hr1Lorf8_dJ_AQ1XDDqQel2p8XFGVrri-rfn_9OpvXVIN0irhEzl8GFE9eCG5rwZD1CYzHQkbLGWRgNLtk3XZgHQhclSKh4l0NCjAQ3u0JW9MAUYCqDanvoEiCtYNhUg',mdrd: 'CtwYCzrrkaWc7iAs5_nXtIHRx3cW3SdPl4VjbCUwxoHPRbD_4BiyEmyU5nSIJCqXlOtzyBEK0vkeLvdeiV-BREhPLGg3HZSzAhdWosdAr6CtGex4w815b7ITBT7IOayWigE-5DGGcwxu0UIIHVjwQK01sTNl7elmiGxF-hWcw3DMcSV4-3OuoiltEKwK2p-wwXvC1ShVeARO37H6VKjuqxjzowHvUJdqJy9rOtJt',};var a = document.createElement('script');a.src = '/cdn-cgi/challenge-platform/h/g/orchestrate/chl_page/v1?ray=a6b5ae8bf99024f5';window._cf_chl_opt.cOgUHash = location.hash === '' && location.href.indexOf('#') !== -1 ? '#' : location.hash;window._cf_chl_opt.cOgUQuery = location.search === '' && location.href.slice(0, location.href.length - window._cf_chl_opt.cOgUHash.length).indexOf('?') !== -1 ? '?' : location.search;if (window.history && window.history.replaceState) {var ogU = location.pathname + window._cf_chl_opt.cOgUQuery + window._cf_chl_opt.cOgUHash;history.replaceState(null, null,"/?__cf_chl_rt_tk=Chhx33ukiOk4qr6Ue3nQq0rokE9jONDpIzTBpVYX5hrlJbUofch0GMYLN7gH3IWY2bvNqowKS8T7dng1u8vpHC6XIEjW1mipF0xuZub_K_5dZpjycj3OmgHqLtaDsmckRG7H82w"+ window._cf_chl_opt.cOgUHash);a.onload = function() {history.replaceState(null, null, ogU);}}document.getElementsByTagName('head')[0].appendChild(a);}());</script>`
  - `GET https://www.webpagetest.org/` | evidence=`<script>(function(){window._cf_chl_opt = {cFPWv: 'g',cH: 'CpU0tvhaqVlJKz_HYdtbXEpO6aGT9VeP5bTeSwL99DxnJAgz7smDMMDSkMhsmdQV_yNQmsuXCiK1FW1Vpk5FxfRGo4RKwFWTf_fDbYLJKZyxwKF4F_KFdo_Uli-UnfgWgA',cITimeS: '1797507928',cRay: 'a6b5ae885e5e7f00',cTplC:1,cTplO:0,cTplV:5,cType: 'managed',cUPMDTk:"/?__cf_chl_tk=CseZYgnvUPxON9F7aB-YFxBmLVo1flvMgdWQWzy_buhnrDtBo3kfwlOEolZobGqKEOAlxa18Nr52KAZCrUnoLM-lDU5GwhJKqnYewln-05dKn6ft0mCLG0JodNniFsIvxSwHACXQ7wnDSdwM5wxX4SV3OUI3N6k",cvId: '3',cZone: 'www.webpagetest.org',fa:"/?__cf_chl_f_tk=CseZYgnvUPxON9F7aB-YFxBmLVo1flvMgdWQWzy_buhnrDtBo3kfwlOEolZobGqKEOAlxa18Nr52KAZCrUnoLM-lDU5GwhJKqnYewln-05dKn6ft0mCLG0JodNniFsIvxSwHACXQ7wnDSdwM5wxX4SV3OUI3N6k",md: 'CozpjRuLftHPvKsJfe6xASgSOW3XuQClrTt1b9N_9DxIhpmpbAB-41QhhxFtdWTQzPLbZxmviEU96q2489untgp2xu4NsZTFBDXcrnoWw-nFKTFELyQqJKqhM1ZPcQs-3PszPS9Ay5Ix-n2WNhvOVphEDmdlJxphMyrN6FKi6Oo4r0ZulJ3vwd77rgnKWpEpd97FP-CUOFNSvM7us1X3dyW8EGU_iDd6Mk85cKWzng-PBIQ__plvCI5JP_Jr2va1xb2fS0YMINw3RXkNFP2NTAHA3scp-I0WDseMYNpj0iEW-ukc_hN1OC2WRL1SaBWmn49wUags2LCvwfwcdca4nQyHrDlp5-T8x7HtmI-gBYvl00Ml6md6fyw5oAgMxZUcxIC9W0VsXywGLa-4xF-ORbJAQtlmW72w47NMbhFqZjVW-meSpzxvu8M_C05vDRSIhYOsOipQUO0UKuh4vH9MpRxUgTDODN7oq7EfNgGXK0cDBPS41NFUVEPAYOwKGBfA8AdT-yYbn8SrgL9KIBPwRCnBEitui6Zh5yJNlp_y07dZmwqXKyokxItF7KTW9cPjBbdl-rsKu0tJaXApmQUtK2ZIUadVmKkkxvlAFzuQ-VJz1xsZUduKNPbix5YfnOcP2ALPvf85a1rwiJG-YwaxmptJHLHo',mdrd: 'ClXjQSkQvnm7E7ckG4rK1MHxma_Y60twQAXK8nUrr22HQudBw3lIzTEYOgN85MWfQrgmlF-f2FLn05cG5wl48teAvZNFqEKI_FcKK1ijGnIuStF6iiHYK3syzRwPXS_-37tNvceh-OHPvH4iAecdM4f1dyTgFtTYIAvuzk5z9gvBwPzfJMZo0ItqOtWNYhN6ojgsEVnja7Kr--lUFWc0Is8M8tmcQ12DryfVrE2DWZ2hbBrW2_mDFE5KH9lKYudu6fU8FNh4MHpuhXdLZgXJ07los94eFIFTmx2YWrhLWDkn8mqnCRTiNwQa9mtj9uPSeCWDIYgwTqrWjnIGgmmE9-T9sfqjwS_OCEgEs-P63I6QoaSqQ2o0MrBLyoJ0',};var a = document.createElement('script');a.src = '/cdn-cgi/challenge-platform/h/g/orchestrate/chl_page/v1?ray=a6b5ae885e5e7f00';window._cf_chl_opt.cOgUHash = location.hash === '' && location.href.indexOf('#') !== -1 ? '#' : location.hash;window._cf_chl_opt.cOgUQuery = location.search === '' && location.href.slice(0, location.href.length - window._cf_chl_opt.cOgUHash.length).indexOf('?') !== -1 ? '?' : location.search;if (window.history && window.history.replaceState) {var ogU = location.pathname + window._cf_chl_opt.cOgUQuery + window._cf_chl_opt.cOgUHash;history.replaceState(null, null,"/?__cf_chl_rt_tk=CseZYgnvUPxON9F7aB-YFxBmLVo1flvMgdWQWzy_buhnrDtBo3kfwlOEolZobGqKEOAlxa18Nr52KAZCrUnoLM-lDU5GwhJKqnYewln-05dKn6ft0mCLG0JodNniFsIvxSwHACXQ7wnDSdwM5wxX4SV3OUI3N6k"+ window._cf_chl_opt.cOgUHash);a.onload = function() {history.replaceState(null, null, ogU);}}document.getElementsByTagName('head')[0].appendChild(a);}());</script>`
  - `GET https://www.webpagetest.org/testlog.php` | evidence=`<script>(function(){window._cf_chl_opt = {cFPWv: 'g',cH: 'Cr_zn3F8OBnwFeADQNxWJ2lINaDfQPLiytI06zv4zBg5up0Sw2CbIoN_SLzK0cbhL6DZb_k2MXPci4I8yhYt43EbGOgnTsbhLgHxw_FZG-ODXemXEZF9JvH5lKx2jiJtLQ',cITimeS: '1797507930',cRay: 'a6b5ae940e1f7edc',cTplC:1,cTplO:0,cTplV:5,cType: 'managed',cUPMDTk:"/testlog.php?__cf_chl_tk=CgGFDRF2v3SLnHhnMRJsGaUCImOMpyUw-g1Em6Pxn0MjUwGwcoxYv5nadOkUtLGL6WaNR-LxmzwhGuMQIKBQ5xUTfsCWzrzP65P2c2V2iBmPqFZnqC05yAeTN_t4DFyxMNGxP3Y",cvId: '3',cZone: 'www.webpagetest.org',fa:"/testlog.php?__cf_chl_f_tk=CgGFDRF2v3SLnHhnMRJsGaUCImOMpyUw-g1Em6Pxn0MjUwGwcoxYv5nadOkUtLGL6WaNR-LxmzwhGuMQIKBQ5xUTfsCWzrzP65P2c2V2iBmPqFZnqC05yAeTN_t4DFyxMNGxP3Y",md: 'ChsiWtaC8Xf39x67vO8n5XNnyZo0kVSY9vcg2YQVah6ARoZ_3HbJxMGCY6khFHRB5vFZAVukeisIL1rgw7WGRuAn-j09RFhFSyFmVzOKxFoBAB8M-U_FVbo72yCe6_y42B_x1C9Mmolu5Wk6KIL6sfQxgIVF3flJ7b6j2OA3Ta61hEJN31_wgogHEMyNuwsddc0Mt6lp68x7TqbnRQJXxT8fvEliDvkXsxuSiAWXYuwsw9bMJd_uBgko_hLLivlmgve50bJMOkQRxdX_qO5PyHZTW_yNHt-ra_2KWDlEywU3BemJRUho1IRL12jUtPZ-U6-45VCvg0aRtpt0TdIXJMKNGEvjShmY07rot175H5lRa24YEC8qUhIoW199sHYxcXtfZ0TIeCwl4L_X8goPbwrs7rPe4XqIrPrIPxaCGaFz0AGmNRBanq5noFeqQmjVmH3thBi0qT5RONUllsVflQchnCm68PvWOSBLDOtW67i0aJBbG8Mo324jmN1lWDWB4X5R8RcNuqHdoQKhmywTp0ubY2tnWd7nToScK1BzR-YMAcDd3VAmUVOy5p10EH1lDlPDBNXWj2ZQ733BFgEFqnTnOB0oa7IYSaijurP2VwovMdworI810pVM9syWOE9RJGg8sa_YabJAqg',mdrd: 'Cq2AMATJ45h9XOUKzk5O-TXdDNxQoaKbeOYYzYqy5CWN5b4g63fhd-TG7Udyb7ZKbgC9BdQmNQkbpIRhjlPoZ0zhcX6LNvgck_6gu1lS2Po_JzbD3zNlTJ29l1C1YYk9CSbi67DHGoGzhUZiZSffGpvG8w1vCyCk5mijAypQ9IzUaGQFEemIwV81LBgSGEzxOKnwqp8APeNM5ynS7-ZkM0yxWkKoQXaV6YdYsuISgX_Y_9UQfWrCzq6FqBHa_xCjWfVwmiV0N_7mgLQfldb4WjPVNEJV83IEFEb4RnOv8CBjLNZ0zJKnlhTi7w',};var a = document.createElement('script');a.src = '/cdn-cgi/challenge-platform/h/g/orchestrate/chl_page/v1?ray=a6b5ae940e1f7edc';window._cf_chl_opt.cOgUHash = location.hash === '' && location.href.indexOf('#') !== -1 ? '#' : location.hash;window._cf_chl_opt.cOgUQuery = location.search === '' && location.href.slice(0, location.href.length - window._cf_chl_opt.cOgUHash.length).indexOf('?') !== -1 ? '?' : location.search;if (window.history && window.history.replaceState) {var ogU = location.pathname + window._cf_chl_opt.cOgUQuery + window._cf_chl_opt.cOgUHash;history.replaceState(null, null,"/testlog.php?__cf_chl_rt_tk=CgGFDRF2v3SLnHhnMRJsGaUCImOMpyUw-g1Em6Pxn0MjUwGwcoxYv5nadOkUtLGL6WaNR-LxmzwhGuMQIKBQ5xUTfsCWzrzP65P2c2V2iBmPqFZnqC05yAeTN_t4DFyxMNGxP3Y"+ window._cf_chl_opt.cOgUHash);a.onload = function() {history.replaceState(null, null, ogU);}}document.getElementsByTagName('head')[0].appendChild(a);}());</script>`
  - `GET https://www.webpagetest.org/work/` | evidence=`<script type="module" src="https://static.cloudflareinsights.com/beacon.min.js/vce701823e78c4301a35b7e07294d87301792088814092" integrity="sha512-UKNk8GbxkABxKcXYuLkO16EleLGUkcvJWtpSNmExE0Too3ZaFAxTscNWEc1OdAv5/BikHawapSCaiD2XCmp+Bw==" data-cf-beacon='{"version":"2024.11.0","token":"68fd81f5374e45e8a948488e703cd665","spa":2}' crossorigin="anonymous"></script>`

#### FND-0021 — [INFO] Non-Storable Content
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
  - `GET https://www.webpagetest.org/forums/member.php` | evidence=`no-store`
  - `GET https://www.webpagetest.org/forums/memberlist.php` | evidence=`no-store`
  - `GET https://www.webpagetest.org/forums/misc.php` | evidence=`no-store`
  - `GET https://www.webpagetest.org/sitemap.xml` | evidence=`no-store`
- **References:** https://datatracker.ietf.org/doc/html/rfc7234, https://datatracker.ietf.org/doc/html/rfc7231, https://www.w3.org/Protocols/rfc2616/rfc2616-sec13.html

#### FND-0022 — [INFO] Re-examine Cache-control Directives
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

#### FND-0023 — [INFO] Session Management Response Identified
- **Domain / Scanner:** DAST / OWASP ZAP
- **Rule ID:** `ZAP-10112`
- **Location:** `https://www.webpagetest.org/ (3 occurrences)`
- **Risk Attributes:** Confidence: Medium
- **Standards:** OWASP Top 10
- **Description:** The given response has been identified as containing a session management token. The 'Other Info' field contains a set of header tokens that can be used in the Header Based Session Management Method. If the request is in a context which has a Session Management Method set to "Auto-Detect" then this rule will change the session management to use the tokens identified.
- **Remediation:** This is an informational alert rather than a vulnerability and so there is nothing to fix.
- **Affected Instances (3 shown):**
  - `GET https://www.webpagetest.org/` | param=`__cf_bm` | evidence=`__cf_bm`
  - `GET https://www.webpagetest.org/robots.txt` | param=`__cf_bm` | evidence=`__cf_bm`
  - `GET https://www.webpagetest.org/robots.txt` | param=`__cf_bm` | evidence=`__cf_bm`
- **References:** https://www.zaproxy.org/docs/desktop/addons/authentication-helper/session-mgmt-id/

#### FND-0024 — [INFO] Storable and Cacheable Content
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
