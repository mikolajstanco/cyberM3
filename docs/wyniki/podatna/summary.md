<!-- devsecops-security-gate -->
## 🛡️ Security gate: ❌ ZABLOKOWANO

| Narzędzie | Rodzaj | 🟣 CRIT | 🔴 HIGH | 🟠 MED | 🟡 LOW | 🔵 INFO | Próg blokady | Wynik |
|---|---|---:|---:|---:|---:|---:|---|---|
| Semgrep | SAST | 0 | 7 | 3 | 0 | 0 | ≥ MEDIUM | ❌ 10 blok. |
| Bandit | SAST | 0 | 2 | 2 | 2 | 0 | ≥ MEDIUM | ❌ 4 blok. |
| Trivy | SCA / IaC / sekrety | 0 | 7 | 12 | 3 | 0 | ≥ HIGH | ❌ 7 blok. |
| OWASP ZAP | DAST | 0 | 3 | 3 | 5 | 3 | ≥ HIGH | ❌ 3 blok. |

### Problemy blokujące (24)

| Ważność | Narzędzie | Reguła | Lokalizacja | Opis |
|---|---|---|---|---|
| 🔴 HIGH | Semgrep (SAST) | `dangerous-subprocess-use` | `app/main.py:100` | Detected subprocess function 'run' with user controlled data. A malicious actor could leverage this to perform command injection. You may consider using 'shlex… |
| 🔴 HIGH | Semgrep (SAST) | `flask-hardcoded-secret-key` | `app/main.py:37` | SECRET_KEY zapisany w kodzie źródłowym. Klucz podpisuje ciasteczka sesji, a jego ujawnienie (repozytorium, obraz) pozwala je fałszować. Wczytaj go ze zmiennej … |
| 🔴 HIGH | Semgrep (SAST) | `jinja-safe-filter` | `app/templates/search.html:11` | Filtr \|safe wyłącza automatyczne escapowanie Jinja2. Dane użytkownika wyświetlone w ten sposób prowadzą do XSS. Usuń \|safe lub oczyść dane. |
| 🔴 HIGH | Semgrep (SAST) | `sqlite-execute-formatted-sql` | `app/main.py:81` | Zapytanie SQL budowane z danych przez f-string, konkatenację lub formatowanie. Użyj zapytania parametryzowanego, np. execute("... WHERE name LIKE ?", (wartosc,… |
| 🔴 HIGH | Semgrep (SAST) | `subprocess-injection` | `app/main.py:99` | Detected user input entering a `subprocess` call unsafely. This could result in a command injection vulnerability. An attacker could use this vulnerability to … |
| 🔴 HIGH | Semgrep (SAST) | `subprocess-shell-true` | `app/main.py:101` | Found 'subprocess' function 'run' with 'shell=True'. This is dangerous because this call will spawn the command using a shell process. Doing so propagates curr… |
| 🔴 HIGH | Semgrep (SAST) | `tainted-sql-string` | `app/main.py:83` | Detected user input used to manually construct a SQL string. This is usually bad practice because manual construction could accidentally result in a SQL inject… |
| 🟠 MEDIUM | Semgrep (SAST) | `avoid_app_run_with_bad_host` | `app/main.py:115` | Running flask app with host 0.0.0.0 could expose the server publicly. |
| 🟠 MEDIUM | Semgrep (SAST) | `debug-enabled` | `app/main.py:115` | Detected Flask app with debug=True. Do not deploy to production with this flag enabled as it will leak sensitive information. Instead, consider using Flask con… |
| 🟠 MEDIUM | Semgrep (SAST) | `sql-injection-db-cursor-execute` | `app/main.py:78` | User-controlled data from a request is passed to 'execute()'. This could lead to a SQL injection and therefore protected information could be leaked. Instead, … |
| 🔴 HIGH | Bandit (SAST) | `B201 flask_debug_true` | `app/main.py:115` | A Flask app appears to be run with debug=True, which exposes the Werkzeug debugger and allows the execution of arbitrary code. |
| 🔴 HIGH | Bandit (SAST) | `B602 subprocess_popen_with_shell_equals_true` | `app/main.py:101` | subprocess call with shell=True identified, security issue. |
| 🟠 MEDIUM | Bandit (SAST) | `B104 hardcoded_bind_all_interfaces` | `app/main.py:115` | Possible binding to all interfaces. |
| 🟠 MEDIUM | Bandit (SAST) | `B608 hardcoded_sql_expressions` | `app/main.py:83` | Possible SQL injection vector through string-based query construction. |
| 🔴 HIGH | Trivy (SCA) | `CVE-2023-25577` | `requirements.txt` | werkzeug 2.2.2 → 2.2.3: python-werkzeug: high resource usage when parsing multipart form data with many fields |
| 🔴 HIGH | Trivy (SCA) | `CVE-2023-30861` | `requirements.txt` | flask 2.2.2 → 2.3.2, 2.2.5: flask: Possible disclosure of permanent session cookie due to missing Vary: Cookie header |
| 🔴 HIGH | Trivy (SCA) | `CVE-2024-1135` | `requirements.txt` | gunicorn 21.2.0 → 22.0.0: python-gunicorn: HTTP Request Smuggling due to improper validation of Transfer-Encoding headers |
| 🔴 HIGH | Trivy (SCA) | `CVE-2024-34069` | `requirements.txt` | werkzeug 2.2.2 → 3.0.3: python-werkzeug: user may execute code on a developer's machine |
| 🔴 HIGH | Trivy (SCA) | `CVE-2024-6827` | `requirements.txt` | gunicorn 21.2.0 → 22.0.0: gunicorn: HTTP Request Smuggling in benoitc/gunicorn |
| 🔴 HIGH | Trivy (IaC) | `DS-0002` | `Dockerfile` | Image user should not be 'root': Specify at least 1 USER command in Dockerfile with non-root user as argument |
| 🔴 HIGH | Trivy (IaC) | `DS-0029` | `Dockerfile:10` | 'apt-get' missing '--no-install-recommends': '--no-install-recommends' flag is missed: 'apt-get update && apt-get install -y iputils-ping' |
| 🔴 HIGH | OWASP ZAP (DAST) | `40012` | `GET /search [q]` | Cross Site Scripting (Reflected) |
| 🔴 HIGH | OWASP ZAP (DAST) | `40026` | `GET /search (+1)` | Cross Site Scripting (DOM Based) |
| 🔴 HIGH | OWASP ZAP (DAST) | `90020` | `GET /tools/ping [host]` | Remote OS Command Injection |

<details><summary>Pozostałe ustalenia, nieblokujące (28)</summary>

| Ważność | Narzędzie | Reguła | Lokalizacja | Opis |
|---|---|---|---|---|
| 🟡 LOW | Bandit (SAST) | `B105 hardcoded_password_string` | `app/main.py:37` | Possible hardcoded password: 'super-tajny-klucz-123' |
| 🟡 LOW | Bandit (SAST) | `B404 blacklist` | `app/main.py:15` | Consider possible security implications associated with the subprocess module. |
| 🟠 MEDIUM | Trivy (SCA) | `CVE-2023-46136` | `requirements.txt` | werkzeug 2.2.2 → 3.0.1, 2.3.8: python-werkzeug: high resource consumption leading to denial of service |
| 🟠 MEDIUM | Trivy (SCA) | `CVE-2024-22195` | `requirements.txt` | jinja2 3.1.2 → 3.1.3: jinja2: HTML attribute injection when passing user input as keys to xmlattr filter |
| 🟠 MEDIUM | Trivy (SCA) | `CVE-2024-34064` | `requirements.txt` | jinja2 3.1.2 → 3.1.4: jinja2: accepts keys containing non-attribute characters |
| 🟠 MEDIUM | Trivy (SCA) | `CVE-2024-49766` | `requirements.txt` | werkzeug 2.2.2 → 3.0.6: werkzeug: python-werkzeug: Werkzeug safe_join not safe on Windows |
| 🟠 MEDIUM | Trivy (SCA) | `CVE-2024-49767` | `requirements.txt` | werkzeug 2.2.2 → 3.0.6: werkzeug: python-werkzeug: Werkzeug possible resource exhaustion when parsing file data in forms |
| 🟠 MEDIUM | Trivy (SCA) | `CVE-2024-56201` | `requirements.txt` | jinja2 3.1.2 → 3.1.5: jinja2: Jinja has a sandbox breakout through malicious filenames |
| 🟠 MEDIUM | Trivy (SCA) | `CVE-2024-56326` | `requirements.txt` | jinja2 3.1.2 → 3.1.5: jinja2: Jinja has a sandbox breakout through indirect reference to format method |
| 🟠 MEDIUM | Trivy (SCA) | `CVE-2025-27516` | `requirements.txt` | jinja2 3.1.2 → 3.1.6: jinja2: Jinja sandbox breakout through attr filter selecting format method |
| 🟠 MEDIUM | Trivy (SCA) | `CVE-2025-66221` | `requirements.txt` | werkzeug 2.2.2 → 3.1.4: Werkzeug: Werkzeug: Denial of service via Windows device names in path segments |
| 🟠 MEDIUM | Trivy (SCA) | `CVE-2026-102598` | `requirements.txt` | werkzeug 2.2.2 → 3.1.9: werkzeug: werkzeug: Denial of Service via safe_join() Windows special device paths |
| 🟠 MEDIUM | Trivy (SCA) | `CVE-2026-21860` | `requirements.txt` | werkzeug 2.2.2 → 3.1.5: Werkzeug safe_join() allows Windows special device names with compound extensions |
| 🟠 MEDIUM | Trivy (SCA) | `CVE-2026-27199` | `requirements.txt` | werkzeug 2.2.2 → 3.1.6: Werkzeug safe_join() allows Windows special device names |
| 🟡 LOW | Trivy (SCA) | `CVE-2023-23934` | `requirements.txt` | werkzeug 2.2.2 → 2.2.3: python-werkzeug: cookie prefixed with = can shadow unprefixed cookie |
| 🟡 LOW | Trivy (SCA) | `CVE-2026-27205` | `requirements.txt` | flask 2.2.2 → 3.1.3: flask: Flask: Information disclosure via improper caching of session data |
| 🟡 LOW | Trivy (IaC) | `DS-0026` | `Dockerfile` | No HEALTHCHECK defined: Add HEALTHCHECK instruction in your Dockerfile |
| 🟠 MEDIUM | OWASP ZAP (DAST) | `10020` | `GET / [x-frame-options] (+4)` | Missing Anti-clickjacking Header |
| 🟠 MEDIUM | OWASP ZAP (DAST) | `10038` | `GET / (+4)` | Content Security Policy (CSP) Header Not Set |
| 🟠 MEDIUM | OWASP ZAP (DAST) | `10106` | `GET /` | HTTP Only Site |
| 🟡 LOW | OWASP ZAP (DAST) | `10021` | `GET / [x-content-type-options] (+4)` | X-Content-Type-Options Header Missing |
| 🟡 LOW | OWASP ZAP (DAST) | `10063` | `GET / (+4)` | Permissions Policy Header Not Set |
| 🟡 LOW | OWASP ZAP (DAST) | `90004` | `GET / [Cross-Origin-Embedder-Policy] (+3)` | Cross-Origin-Embedder-Policy Header Missing or Invalid |
| 🟡 LOW | OWASP ZAP (DAST) | `90004` | `GET / [Cross-Origin-Opener-Policy] (+3)` | Cross-Origin-Opener-Policy Header Missing or Invalid |
| 🟡 LOW | OWASP ZAP (DAST) | `90004` | `GET / [Cross-Origin-Resource-Policy] (+4)` | Cross-Origin-Resource-Policy Header Missing or Invalid |
| 🔵 INFO | OWASP ZAP (DAST) | `10031` | `GET /search [q] (+1)` | User Controllable HTML Element Attribute (Potential XSS) |
| 🔵 INFO | OWASP ZAP (DAST) | `10049` | `GET / (+4)` | Storable and Cacheable Content |
| 🔵 INFO | OWASP ZAP (DAST) | `10049` | `GET /static/style.css` | Storable but Non-Cacheable Content |

</details>

**Co dalej:** popraw kod i wypchnij nowy commit – pipeline uruchomi się ponownie. Fałszywe alarmy oznacz z uzasadnieniem (`# nosemgrep`, `# nosec`, `.trivyignore`, `security/zap-rules.tsv`).

Raporty szczegółowe (ZAP HTML, SARIF, JSON): artefakty przebiegu w katalogu `reports/`.
