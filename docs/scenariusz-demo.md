# Scenariusz demonstracji (prezentacja zespołowa)

Cel pokazu: pokazać, że pipeline CI/CD **sam wykrywa** podatności (SAST + DAST),
**blokuje** wadliwą zmianę i że zespół **reaguje** poprawką, po której zmiana przechodzi.

Aplikacja: „Panel administratora sieci”, czyli wewnętrzny panel działu IT z wyszukiwarką urządzeń
w inwentarzu i diagnostyką sieci (`ping`). Panele administracyjne (routery, NAS, panele hostingu)
to w praktyce typowe miejsce na wstrzyknięcie polecenia w funkcji „ping”.

Czas: ok. 6–12 minut. Przebieg pipeline na GitHubie trwa ok. 4 minuty dla wersji podatnej
i ok. 3 minuty dla poprawionej, więc przebieg „czerwony” warto uruchomić na początku swojej
części (albo przed prezentacją) i wrócić do niego po pokazie ataku.

## Przygotowanie (dzień wcześniej)

1. Repozytorium na GitHubie z kodem z gałęzi `main` i włączoną ochroną gałęzi
   (wymagane checki: `Security gate`, `Testy jednostkowe`), zob. README.
2. Jeden zielony przebieg na `main` (zakładka **Actions**) i opublikowany obraz w **Packages**.
3. Obrazy obu wersji aplikacji do ataku na żywo (na gałęzi `main`, bez tworzenia gałęzi):
   ```bash
   docker build -t devsecops-demo:local .
   git apply demo/vulnerable.patch && docker build -t devsecops-demo:vuln . ; git apply -R demo/vulnerable.patch
   ```
4. Raporty offline na wypadek problemów z siecią: `docs/wyniki/` (albo `scripts/scan.sh all`).

## Uruchomienie przebiegu „czerwonego”

```bash
git switch main && git pull
DEMO_BRANCH=demo/na-zywo scripts/demo.sh inject
git push -u origin demo/na-zywo
```

PR: https://github.com/mikolajstanco/cyberM3/compare/main...demo/na-zywo?expand=1 → **Create pull request**
(albo `gh pr create`, jeśli jest zainstalowany).

**Poprawkę (`scripts/demo.sh fix && git push`) wypychaj dopiero, gdy czerwony przebieg się skończy.**
Pipeline przerywa poprzedni przebieg tej samej gałęzi, więc zbyt wczesny push ukryje czerwony wynik.

## Przebieg pokazu

| Krok | Co pokazujemy | Gdzie |
|---|---|---|
| 1 | Aplikacja działa: wyszukiwarka urządzeń i ping | `docker run …`, przeglądarka |
| 2 | Pipeline: graf zadań test / SAST / SCA / DAST → security gate → deploy | Actions → przebieg na `main` |
| 3 | Zmiana „nowa wersja wyszukiwarki” w PR: na pierwszy rzut oka niewinna | PR → zakładka *Files changed* |
| 4 | **Wykrycie:** czerwone checki `Security gate` i `Testy jednostkowe` | PR → *Checks* |
| 5 | **Raport w PR:** komentarz security gate z tabelą problemów | PR → *Conversation* |
| 6 | **SAST:** Semgrep/Bandit wskazują linię kodu (SQLi, `shell=True`, `\|safe`, sekret, debug) | *Files changed* (adnotacje) / zakładka *Security* |
| 7 | **DAST:** ZAP potwierdza podatności na działającej aplikacji (XSS, command injection, nagłówki) | artefakt `reports-dast` → `zap.html` |
| 8 | **SCA/IaC:** Trivy: stare Flask/Werkzeug/Jinja2/gunicorn z CVE, kontener jako root | artefakt `reports-sca` / log zadania |
| 9 | **Blokada:** przycisk *Merge* nieaktywny (wymagany check nie przeszedł) | PR |
| 10 | **Reakcja:** `scripts/demo.sh fix && git push` | terminal |
| 11 | Nowy przebieg zielony, komentarz w PR zaktualizowany na ✅, *Merge* odblokowany | PR |
| 12 | (opcjonalnie) Atak na żywo na wersję podatną i ten sam atak na poprawioną | przeglądarka |

## Ładunki do pokazu na żywo (tylko lokalny kontener!)

Obie wersje obok siebie, **tylko na 127.0.0.1** (wersja podatna daje roota każdemu, kto do niej dotrze):

```bash
docker run -d --rm --name cyberm3-podatna -p 127.0.0.1:8001:8000 devsecops-demo:vuln
docker run -d --rm --name cyberm3-bezpieczna -p 127.0.0.1:8000:8000 devsecops-demo:local
```

| Podatność | URL (podatna: port 8001; ten sam adres na 8000 = wersja poprawiona) |
|---|---|
| Command injection (RCE jako root) | `http://localhost:8001/tools/ping?host=127.0.0.1;id` |
| Reflected XSS | `http://localhost:8001/search?q=<img src=x onerror=alert(document.domain)>` |
| SQL injection (wszystkie rekordy) | `http://localhost:8001/search?q=zzz' OR 1=1 --` |
| Wyciek błędu SQL | `http://localhost:8001/search?q='` |

Na wersji poprawionej te same żądania zwracają „Brak wyników.”, tekst escapowany
lub błąd 400 „Podaj poprawny adres IPv4 lub IPv6”. W `docker ps` wersja poprawiona ma status
`(healthy)`, a podatna nie (brak HEALTHCHECK, Trivy DS-0026).

## Po pokazie

1. PR z pokazu: **Close pull request** (nie scalać).
2. `docker stop cyberm3-podatna cyberm3-bezpieczna`
3. `git switch main && git branch -D demo/na-zywo && git push origin --delete demo/na-zywo`

## Podział wypowiedzi (propozycja)

- Osoba 1: problem i wymagania (shift-left, OWASP Top 10, koszt późnego wykrycia).
- Osoba 2: architektura pipeline i narzędzia (SAST, SCA, DAST, security gate).
- Osoba 3: demonstracja (kroki 3–11).
- Osoba 4: wyniki testów, porównanie narzędzi, ograniczenia i wnioski.
