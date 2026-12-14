# Projekt 16.1: wdrożenie SAST i DAST w CI/CD

> **Moduł 3, grupa 16: DevSecOps, sieci i Zero Trust.**
> *Opis projektu:* podłącz narzędzia SAST/DAST do demonstracyjnej aplikacji i procesu automatycznego budowania.
> *Oczekiwany rezultat:* pipeline, raporty i pokaz reakcji na wykryty problem.

Repozytorium: https://github.com/mikolajstanco/cyberM3. Zawiera:

- **aplikację demonstracyjną** (Flask + SQLite): „Panel administratora sieci”, czyli wewnętrzny
  panel działu IT z wyszukiwarką urządzeń w inwentarzu i diagnostyką sieci (`ping`). Jest w wersji poprawionej
  oraz łatkę `demo/vulnerable.patch`, która przywraca wersję z typowymi podatnościami OWASP Top 10,
- **pipeline GitHub Actions** z testami, SAST (Semgrep, Bandit), SCA/IaC/sekretami (Trivy)
  i DAST (OWASP ZAP), zakończony **security gate** i publikacją obrazu,
- **raporty**: SARIF (zakładka *Security*), HTML/JSON/Markdown oraz raport zbiorczy,
- **scenariusz pokazu reakcji** na wykryty problem (`scripts/demo.sh`, `docs/scenariusz-demo.md`).

Wszystkie testy bezpieczeństwa działają wyłącznie na własnej aplikacji, uruchomionej
w izolowanej sieci Dockera na maszynie CI lub lokalnie. Urządzenia w inwentarzu mają adresy
z puli dokumentacyjnej 192.0.2.0/24 (RFC 5737), więc ping z panelu nie trafia w żadne prawdziwe urządzenie.

---

## 1. Architektura pipeline

```mermaid
flowchart LR
    dev([Commit / Pull request]) --> test[Testy jednostkowe<br/>pytest]
    dev --> sast[SAST<br/>Semgrep + Bandit]
    dev --> sca[SCA / IaC / sekrety<br/>Trivy]
    dev --> dast[DAST<br/>build obrazu → kontener → OWASP ZAP]
    sast --> gate{Security gate<br/>policy.json}
    sca --> gate
    dast --> gate
    gate -- przepuszczono --> deploy[Publikacja obrazu<br/>GHCR, tylko main]
    test --> deploy
    gate -- zablokowano --> react[Reakcja:<br/>czerwony check, blokada merge,<br/>komentarz w PR, SARIF, issue]
```

| Zadanie (job) | Narzędzia | Co sprawdza | Raporty |
|---|---|---|---|
| `test` | pytest | testy funkcjonalne + **regresyjne testy bezpieczeństwa** | log |
| `sast` | Semgrep (`p/python`, `p/flask`, `p/secrets` + reguły własne), Bandit | kod źródłowy Pythona i szablony Jinja2 | `semgrep.sarif/json`, `bandit.sarif/json` |
| `sca` | Trivy `fs` | podatne zależności (CVE), konfiguracja `Dockerfile`, sekrety w plikach | `trivy.sarif/json` |
| `dast` | OWASP ZAP *full scan* | działająca aplikacja: spider + aktywne ataki (XSS, SQLi, command injection…) + analiza pasywna nagłówków | `zap.html/json/md`, `app.log` |
| `security-gate` | `scripts/security_gate.py` | łączy raporty, porównuje z progami z `security/policy.json` | `summary.md/html/json`, komentarz w PR, *job summary* |
| `deploy` | Docker, GHCR | publikuje obraz **tylko** gdy testy i gate przeszły (gałąź `main`) | obraz `ghcr.io/<repo>` |

Zasady projektowe:

- **Shift-left:** skany przy każdym PR, zanim kod trafi na `main`.
- **Jedno źródło prawdy:** `scripts/scan.sh` jest wywoływany zarówno lokalnie, jak i w CI.
  Narzędzia działają w kontenerach o przypiętych wersjach, więc wyniki są powtarzalne.
- **Skanery raportują, gate decyduje:** progi blokady są w jednym pliku (`security/policy.json`).
- **Fail-closed:** brak raportu (awaria skanera) blokuje pipeline tak samo jak podatność.
- **Najmniejsze uprawnienia:** domyślnie `contents: read`; zadania dostają tylko potrzebne
  uprawnienia (`security-events`, `pull-requests`, `issues`, `packages`).

## 2. Struktura repozytorium

```text
.github/workflows/devsecops.yml  pipeline CI/CD
.github/dependabot.yml           automatyczne PR z aktualizacjami zależności
app/                             aplikacja Flask (main.py, szablony, CSS)
tests/                           pytest: testy funkcjonalne i regresyjne testy bezpieczeństwa
Dockerfile                       obraz aplikacji (non-root, HEALTHCHECK)
requirements*.txt                przypięte zależności
security/policy.json             progi security gate
security/semgrep-rules.yml       własne reguły Semgrep
security/zap-rules.tsv           konfiguracja reguł OWASP ZAP
.semgrepignore, .trivyignore     wykluczenia i zaakceptowane ryzyka
scripts/scan.sh                  skany: sast | sca | dast | gate | all | clean
scripts/security_gate.py         agregacja raportów i decyzja (Python, bez zależności)
scripts/demo.sh                  pokaz: inject | fix | status
demo/vulnerable.patch            łatka wprowadzająca podatności (wersja „przed”)
docs/scenariusz-demo.md          scenariusz prezentacji
```

## 3. Uruchomienie lokalne

Wymagania: Docker (Desktop) i `bash`; `python3` jest opcjonalny.

```bash
# aplikacja
docker build -t devsecops-demo .
docker run --rm -p 8000:8000 devsecops-demo      # http://localhost:8000

# pełny zestaw skanów + security gate (ok. 4–6 min, raporty w reports/)
./scripts/scan.sh all
open reports/summary.html reports/zap.html

# pojedyncze etapy
./scripts/scan.sh sast
./scripts/scan.sh sca
./scripts/scan.sh dast
./scripts/scan.sh gate
```

Testy jednostkowe bez instalowania czegokolwiek na hoście:

```bash
docker run --rm -v "$PWD:/src" -w /src python:3.12-slim sh -c "pip install -q -r requirements.txt -r requirements-dev.txt && python -m pytest -v"
```

## 4. Uruchomienie w GitHub Actions

1. Utwórz repozytorium na GitHubie (najlepiej **publiczne**: GitHub Code Scanning jest wtedy
   bezpłatny; w prywatnym upload SARIF wymaga Advanced Security, a krok jest pomijany bez błędu).
2. Wypchnij kod:
   ```bash
   git init -b main
   git add -A
   git commit -m "Projekt 16.1: SAST i DAST w CI/CD"
   git remote add origin git@github.com:<organizacja>/<repo>.git
   git push -u origin main
   ```
3. **Settings → Branches → Add branch ruleset** (lub *Branch protection rule*) dla `main`:
   - *Require a pull request before merging*,
   - *Require status checks to pass*: `Security gate` oraz `Testy jednostkowe`.

   Dopiero to zamienia czerwony status w **twardą blokadę scalenia**.
4. Po pierwszym przebiegu: **Actions** (graf zadań, *Summary* z tabelą gate),
   **Security → Code scanning** (alerty SARIF), **Packages** (opublikowany obraz).

## 5. Pokaz reakcji na wykryty problem

```bash
./scripts/demo.sh inject                 # gałąź demo/podatnosci z podatnym kodem (inna nazwa: DEMO_BRANCH=...)
git push -u origin demo/podatnosci
# PR: https://github.com/mikolajstanco/cyberM3/compare/main...demo/podatnosci?expand=1
#     (albo: gh pr create --base main --head demo/podatnosci --title "Nowa wersja wyszukiwarki")
# ... pipeline: czerwony, komentarz w PR, merge zablokowany, deploy pominięty
./scripts/demo.sh fix && git push        # poprawka -> pipeline zielony (dopiero po czerwonym wyniku!)
```

Reakcja pipeline na wykryty problem:

1. **Wykrycie:** SAST wskazuje linię kodu, DAST potwierdza podatność na działającej aplikacji.
2. **Blokada:** `security-gate` kończy się błędem, a wymagany check blokuje *Merge*.
   Na gałęzi `main` dodatkowo nie wykonuje się `deploy`, więc obraz nie trafia do rejestru.
3. **Powiadomienie:** komentarz w PR z tabelą problemów (aktualizowany przy kolejnych przebiegach),
   adnotacje SARIF w *Files changed* / *Security*, podsumowanie w *job summary*.
4. **Eskalacja:** jeśli problem trafi na `main` (np. obejście ochrony gałęzi), tworzone jest issue.
5. **Naprawa i weryfikacja:** poprawka uruchamia pipeline ponownie, a regresyjne testy
   bezpieczeństwa w `tests/` pilnują, żeby błąd nie wrócił.

Szczegółowy scenariusz prezentacji: [docs/scenariusz-demo.md](docs/scenariusz-demo.md).
Bez GitHuba ten sam pokaz da się zrobić lokalnie: `scripts/demo.sh inject && scripts/scan.sh all`,
potem `scripts/demo.sh fix && scripts/scan.sh all`.

Jeśli zmienisz kod aplikacji, odśwież łatkę: nałóż ją (`demo.sh inject`), popraw konflikty,
a następnie wygeneruj ponownie poleceniem `git diff main -- app Dockerfile requirements.txt > demo/vulnerable.patch`.

## 6. Security gate: polityka i triage

`security/policy.json`:

| Narzędzie | Blokuje od | Uwagi |
|---|---|---|
| Semgrep | MEDIUM (`WARNING`) | `ERROR` → HIGH, `WARNING` → MEDIUM, `INFO` → LOW |
| Bandit | MEDIUM | tylko przy pewności (*confidence*) ≥ MEDIUM |
| Trivy | HIGH | CVE w zależnościach, błędy `Dockerfile`, sekrety |
| OWASP ZAP | HIGH | alerty Medium/Low są raportowane, ale nie blokują |

`"fail_at": null` przełącza narzędzie w tryb „tylko raport”, przydatny przy stopniowym
wdrażaniu w istniejącym projekcie.

Fałszywe alarmy oznacza się **w miejscu wystąpienia i z uzasadnieniem**:

- Semgrep: `# nosemgrep: <rule-id>`; przykład w `app/main.py` (funkcja `ping`):
  Semgrep nie rozpoznaje walidacji `ipaddress.ip_address()` jako sanitizera,
  więc decyzja jest opisana w komentarzu i potwierdzona testem `test_security_ping_*`,
- Bandit: `# nosec B603`,
- Trivy: wpis w `.trivyignore` (CVE + uzasadnienie + data przeglądu),
- ZAP: wiersz `IGNORE` w `security/zap-rules.tsv`.

## 7. Wyniki testów

Pomiary lokalne (`scripts/scan.sh all`, Docker Desktop, macOS). Narzędzia: Semgrep 1.188.0,
Bandit 1.9.4, Trivy 0.77.0, OWASP ZAP 2.17.1. Pełne raporty: [docs/wyniki/](docs/wyniki/).

**Podsumowanie security gate**

| Wersja | Semgrep | Bandit | Trivy | OWASP ZAP | pytest | Blokujące | Wynik |
|---|---|---|---|---|---|---|---|
| podatna (`demo.sh inject`) | 10 (7 H, 3 M) | 6 (2 H, 2 M, 2 L) | 22 (7 H, 12 M, 3 L) | 14 typów alertów (3 H, 3 M, 5 L, 3 I) | 13 nie przechodzi / 18 | **24** | ❌ ZABLOKOWANO |
| poprawiona (`main`) | 0 | 0 | 0 | 3 informacyjne | 18 / 18 | **0** | ✅ PRZEPUSZCZONO |

DAST (ZAP *full scan*, 11–13 URL, 143 reguły) trwał ok. 2,5 min dla wersji poprawionej
i kilka minut dłużej dla podatnej, bo dochodzą testy czasowe wstrzyknięć.

**Która technika wykryła którą podatność** (wersja podatna)

| # | Podatność (OWASP 2021 / CWE) | Semgrep | Bandit | Trivy | OWASP ZAP | pytest |
|---|---|---|---|---|---|---|
| 1 | SQL injection w wyszukiwarce (A03, CWE-89) | ✅ 3 reguły, w tym własna | ✅ B608 | – | ❌ | ✅ |
| 2 | Reflected XSS przez `\|safe` w szablonie (A03, CWE-79) | ✅ reguła własna | – | – | ✅ 40012, 40026 | ✅ |
| 3 | OS command injection w `ping` (A03, CWE-78) | ✅ 3 reguły | ✅ B602 | – | ✅ 90020 (`cat /etc/passwd`) | ✅ |
| 4 | `SECRET_KEY` w kodzie (A07, CWE-798) | ✅ reguła własna | ⚠️ B105, LOW: nie blokuje | – | – | ✅ |
| 5 | `debug=True`, nasłuch na 0.0.0.0 (A05) | ✅ | ✅ B201, B104 | – | – | – |
| 6 | Podatne zależności: Flask 2.2.2, Werkzeug 2.2.2, Jinja2 3.1.2, gunicorn 21.2.0 (A06) | – | – | ✅ 19 CVE, w tym 5 HIGH | – | – |
| 7 | Kontener jako root, brak `--no-install-recommends` i HEALTHCHECK (A05) | – | – | ✅ DS-0002, DS-0029, DS-0026 | – | – |
| 8 | Brak nagłówków bezpieczeństwa: CSP, X-Frame-Options, nosniff, COOP/COEP/CORP (A05) | – | – | – | ✅ 10038, 10020, 10021, 90004, 10063 | ✅ |
| 9 | Ujawnianie błędów: traceback SQLite w odpowiedzi (A05, CWE-209) | – | – | – | ❌ | ✅ |

Wnioski z porównania:

- **SAST i DAST się uzupełniają.** SAST wskazał dokładną linię kodu dla wszystkich błędów
  w kodzie (1–5), ale nie widzi konfiguracji działającego serwera. DAST potwierdził
  eksploatowalność XSS i command injection oraz wykrył brakujące nagłówki (8),
  ale nie wykrył SQL injection: zapytanie `LIKE` daje pusty wynik niezależnie od warunku
  logicznego, a komunikaty błędów SQLite z Pythona najpewniej nie pasują do sygnatur ZAP.
- **SCA/IaC to osobna kategoria ryzyka (6–7):** ani SAST kodu, ani DAST nie wykryją
  podatnych bibliotek czy kontenera działającego jako root.
- **Reguły własne mają znaczenie:** XSS w szablonie i sekret w kodzie wykryły tylko
  reguły z `security/semgrep-rules.yml`. Bandit ocenia sekret jako LOW, więc bez reguły
  własnej ten błąd nie zablokowałby pipeline.
- **Fałszywy alarm (triage):** na wersji poprawionej Semgrep zgłaszał 2 alarmy w `ping()`
  mimo walidacji adresu. Po ręcznej weryfikacji oznaczono je `nosemgrep` z uzasadnieniem
  i zabezpieczono testem regresyjnym.
- **Regresyjne testy bezpieczeństwa** (pytest) wychwyciły 13 problemów w wersji podatnej,
  także ujawnianie błędów (9), którego nie zgłosił żaden skaner.

## 8. Ograniczenia i możliwe usprawnienia

- DAST bez uwierzytelnienia: aplikacja nie ma logowania; dla realnych systemów trzeba
  skonfigurować kontekst i użytkownika ZAP (`-n context -U user`).
- *Full scan* ZAP trwa kilka minut. W PR można uruchamiać `zap-baseline.py` (tylko pasywny),
  a pełny skan nocą albo przed wydaniem.
- Wersje obrazów narzędzi są przypięte tagami. Bardziej rygorystycznie: przypiąć po digest (`@sha256:`)
  i akcje GitHuba po SHA commitu (ochrona przed atakami na łańcuch dostaw).
- Brak skanu obrazu systemu bazowego (`trivy image`): pakiety Debiana dochodzą codziennie
  i wymagają osobnej polityki (`--ignore-unfixed`, okno naprawy).
- Możliwe rozszerzenia: CodeQL, Gitleaks (skan historii git), SBOM (Syft/CycloneDX) i podpis
  obrazu (cosign), DefectDojo jako centralny rejestr ustaleń, powiadomienia Slack/Teams.

## 9. Literatura i dokumentacja narzędzi

- OWASP Top 10:2021, https://owasp.org/Top10/
- OWASP DevSecOps Guideline, https://owasp.org/www-project-devsecops-guideline/
- NIST SP 800-218, *Secure Software Development Framework (SSDF) v1.1*, 2022
- Semgrep, dokumentacja, https://semgrep.dev/docs/
- Bandit, dokumentacja, https://bandit.readthedocs.io/
- Trivy, dokumentacja, https://trivy.dev/
- OWASP ZAP, *Docker Packaged Scans*, https://www.zaproxy.org/docs/docker/
- GitHub Docs: *Uploading a SARIF file to GitHub* i *About protected branches*, https://docs.github.com/
- OASIS, *Static Analysis Results Interchange Format (SARIF) v2.1.0*, 2020
