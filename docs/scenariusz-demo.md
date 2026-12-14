# Scenariusz demonstracji (prezentacja zespołowa)

Cel pokazu: pokazać, że pipeline CI/CD **sam wykrywa** podatności (SAST + DAST),
**blokuje** wadliwą zmianę i że zespół **reaguje** poprawką, po której zmiana przechodzi.

Czas: ok. 10–12 minut. Przebieg pipeline na GitHubie trwa ok. 5–7 minut, więc
przebieg „czerwony” warto uruchomić przed prezentacją, a na żywo pokazać jego wynik
(albo puścić go na początku i wrócić do niego po części teoretycznej).

## Przygotowanie (dzień wcześniej)

1. Repozytorium na GitHubie z kodem z gałęzi `main` i włączoną ochroną gałęzi
   (wymagane checki: `Security gate`, `Testy jednostkowe`), zob. README.
2. Jeden zielony przebieg na `main` (zakładka **Actions**) i opublikowany obraz w **Packages**.
3. Przebieg czerwony, przygotowany wcześniej:
   ```bash
   scripts/demo.sh inject
   git push -u origin demo/podatnosci
   gh pr create --base main --head demo/podatnosci --title "Nowa wersja wyszukiwarki" --body "Demo 16.1"
   ```
4. Lokalnie: `scripts/scan.sh all` na wersji podatnej, żeby mieć raporty offline
   (`reports/summary.html`, `reports/zap.html`) na wypadek problemów z siecią.

## Przebieg pokazu

| Krok | Co pokazujemy | Gdzie |
|---|---|---|
| 1 | Aplikacja działa: wyszukiwarka i ping | `docker run -p 8000:8000 …`, przeglądarka |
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

Wersja podatna (`scripts/demo.sh inject`, potem `docker build -t demo:vuln . && docker run --rm -p 8000:8000 demo:vuln`):

| Podatność | URL |
|---|---|
| SQL injection (wszystkie rekordy) | `http://localhost:8000/search?q=zzz' OR 1=1 --` |
| Wyciek błędu SQL | `http://localhost:8000/search?q='` |
| Reflected XSS | `http://localhost:8000/search?q=<img src=x onerror=alert(document.domain)>` |
| Command injection (RCE jako root) | `http://localhost:8000/tools/ping?host=127.0.0.1;id` |

Na wersji poprawionej te same żądania zwracają „Brak wyników.”, tekst escapowany
lub błąd 400 „Podaj poprawny adres IPv4 lub IPv6”.

## Podział wypowiedzi (propozycja)

- Osoba 1: problem i wymagania (shift-left, OWASP Top 10, koszt późnego wykrycia).
- Osoba 2: architektura pipeline i narzędzia (SAST, SCA, DAST, security gate).
- Osoba 3: demonstracja (kroki 3–11).
- Osoba 4: wyniki testów, porównanie narzędzi, ograniczenia i wnioski.
