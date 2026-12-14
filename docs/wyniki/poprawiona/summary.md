<!-- devsecops-security-gate -->
## 🛡️ Security gate: ✅ PRZEPUSZCZONO

| Narzędzie | Rodzaj | 🟣 CRIT | 🔴 HIGH | 🟠 MED | 🟡 LOW | 🔵 INFO | Próg blokady | Wynik |
|---|---|---:|---:|---:|---:|---:|---|---|
| Semgrep | SAST | 0 | 0 | 0 | 0 | 0 | ≥ MEDIUM | ✅ OK |
| Bandit | SAST | 0 | 0 | 0 | 0 | 0 | ≥ MEDIUM | ✅ OK |
| Trivy | SCA / IaC / sekrety | 0 | 0 | 0 | 0 | 0 | ≥ HIGH | ✅ OK |
| OWASP ZAP | DAST | 0 | 0 | 0 | 0 | 3 | ≥ HIGH | ✅ OK |

<details><summary>Pozostałe ustalenia, nieblokujące (3)</summary>

| Ważność | Narzędzie | Reguła | Lokalizacja | Opis |
|---|---|---|---|---|
| 🔵 INFO | OWASP ZAP (DAST) | `10031` | `GET /search [q] (+1)` | User Controllable HTML Element Attribute (Potential XSS) |
| 🔵 INFO | OWASP ZAP (DAST) | `10049` | `GET / (+4)` | Non-Storable Content |
| 🔵 INFO | OWASP ZAP (DAST) | `10049` | `GET /static/style.css` | Storable but Non-Cacheable Content |

</details>

Wszystkie skanery zakończyły pracę i żadne ustalenie nie przekracza progów z `security/policy.json`.

Raporty szczegółowe (ZAP HTML, SARIF, JSON): artefakty przebiegu w katalogu `reports/`.
