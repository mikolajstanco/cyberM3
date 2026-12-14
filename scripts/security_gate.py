#!/usr/bin/env python3
"""Security gate: łączy raporty SAST/SCA/DAST i decyduje, czy zmiana może przejść dalej.

Wejście (katalog --reports):
  semgrep.json  Semgrep (SAST)
  bandit.json   Bandit (SAST dla Pythona)
  trivy.json    Trivy fs (SCA: zależności, IaC: Dockerfile, sekrety)
  zap.json      OWASP ZAP full scan (DAST)

Wyjście (ten sam katalog):
  summary.md    podsumowanie dla GitHub (job summary, komentarz w PR, zgłoszenie)
  summary.html  raport zbiorczy do dokumentacji i prezentacji
  summary.json  dane w formacie maszynowym

Kod wyjścia: 0 = przepuszczono, 1 = zablokowano, 2 = błąd konfiguracji.
Brak wymaganego raportu blokuje pipeline (zasada fail-closed).
Bez zależności zewnętrznych, działa na Pythonie >= 3.9.
"""

from __future__ import annotations

import argparse
import datetime as dt
import html
import json
import os
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Callable, Iterable
from urllib.parse import urlsplit

SEVERITIES = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
RANK = {name: i for i, name in enumerate(SEVERITIES)}
ICON = {"CRITICAL": "🟣", "HIGH": "🔴", "MEDIUM": "🟠", "LOW": "🟡", "INFO": "🔵"}


@dataclass
class Finding:
    tool: str
    category: str
    severity: str
    rule: str
    title: str
    location: str
    confidence: str = ""
    blocking: bool = False


@dataclass
class ToolResult:
    key: str
    name: str
    kind: str
    report: str
    fail_at: str | None
    required: bool
    status: str = "ok"  # ok | blocked | missing | error
    message: str = ""
    findings: list[Finding] = field(default_factory=list)

    def counts(self) -> dict[str, int]:
        out = {s: 0 for s in SEVERITIES}
        for f in self.findings:
            out[f.severity] += 1
        return out

    @property
    def blocking(self) -> list[Finding]:
        return [f for f in self.findings if f.blocking]


# --------------------------------------------------------------------------- parsery


def _one_line(text: str | None, limit: int = 160) -> str:
    text = " ".join((text or "").split())
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _norm(sev: str | None, default: str = "MEDIUM") -> str:
    sev = (sev or "").upper()
    aliases = {"ERROR": "HIGH", "WARNING": "MEDIUM", "INFORMATIONAL": "INFO", "UNKNOWN": "LOW"}
    sev = aliases.get(sev, sev)
    return sev if sev in RANK else default


def parse_semgrep(data: dict) -> Iterable[Finding]:
    for r in data.get("results", []):
        extra = r.get("extra", {})
        yield Finding(
            tool="Semgrep",
            category="SAST",
            severity=_norm(extra.get("severity")),
            rule=r.get("check_id", "?").split(".")[-1],
            title=_one_line(extra.get("message")),
            location=f"{r.get('path')}:{r.get('start', {}).get('line', '?')}",
            confidence=str(extra.get("metadata", {}).get("confidence", "")).upper(),
        )


def parse_bandit(data: dict) -> Iterable[Finding]:
    for r in data.get("results", []):
        yield Finding(
            tool="Bandit",
            category="SAST",
            severity=_norm(r.get("issue_severity")),
            rule=f"{r.get('test_id')} {r.get('test_name')}",
            title=_one_line(r.get("issue_text")),
            location=f"{r.get('filename')}:{r.get('line_number')}",
            confidence=(r.get("issue_confidence") or "").upper(),
        )


def parse_trivy(data: dict) -> Iterable[Finding]:
    for res in data.get("Results") or []:
        target = res.get("Target", "?")
        for v in res.get("Vulnerabilities") or []:
            fixed = v.get("FixedVersion") or "brak poprawki"
            yield Finding(
                tool="Trivy",
                category="SCA",
                severity=_norm(v.get("Severity")),
                rule=v.get("VulnerabilityID", "?"),
                title=_one_line(
                    f"{v.get('PkgName')} {v.get('InstalledVersion')} → {fixed}: {v.get('Title', '')}"
                ),
                location=target,
            )
        for m in res.get("Misconfigurations") or []:
            if m.get("Status", "FAIL") != "FAIL":
                continue
            line = (m.get("CauseMetadata") or {}).get("StartLine")
            yield Finding(
                tool="Trivy",
                category="IaC",
                severity=_norm(m.get("Severity")),
                rule=m.get("ID") or m.get("AVDID") or "?",
                title=_one_line(f"{m.get('Title')}: {m.get('Message', '')}"),
                location=f"{target}:{line}" if line else target,
            )
        for s in res.get("Secrets") or []:
            yield Finding(
                tool="Trivy",
                category="Secrets",
                severity=_norm(s.get("Severity")),
                rule=s.get("RuleID", "?"),
                title=_one_line(s.get("Title")),
                location=f"{target}:{s.get('StartLine', '?')}",
            )


ZAP_RISK = {"3": "HIGH", "2": "MEDIUM", "1": "LOW", "0": "INFO"}
ZAP_CONFIDENCE = {"0": "FALSE_POSITIVE", "1": "LOW", "2": "MEDIUM", "3": "HIGH", "4": "CONFIRMED"}


def parse_zap(data: dict) -> Iterable[Finding]:
    for site in data.get("site", []):
        for a in site.get("alerts", []):
            confidence = ZAP_CONFIDENCE.get(str(a.get("confidence")), "")
            if confidence == "FALSE_POSITIVE":
                continue
            instances = a.get("instances") or []
            if instances:
                first = instances[0]
                parts = urlsplit(first.get("uri", ""))
                location = f"{first.get('method', 'GET')} {parts.path or '/'}"
                if first.get("param"):
                    location += f" [{first['param']}]"
                if len(instances) > 1:
                    location += f" (+{len(instances) - 1})"
            else:
                location = site.get("@name", "?")
            yield Finding(
                tool="OWASP ZAP",
                category="DAST",
                severity=ZAP_RISK.get(str(a.get("riskcode")), "INFO"),
                rule=str(a.get("pluginid", "?")),
                title=_one_line(a.get("alert") or a.get("name")),
                location=location,
                confidence=confidence,
            )


TOOLS: dict[str, tuple[str, str, str, Callable[[dict], Iterable[Finding]]]] = {
    # klucz: (nazwa, rodzaj testu, plik raportu, parser)
    "semgrep": ("Semgrep", "SAST", "semgrep.json", parse_semgrep),
    "bandit": ("Bandit", "SAST", "bandit.json", parse_bandit),
    "trivy": ("Trivy", "SCA / IaC / sekrety", "trivy.json", parse_trivy),
    "zap": ("OWASP ZAP", "DAST", "zap.json", parse_zap),
}


# --------------------------------------------------------------------------- logika


def evaluate(reports: Path, policy: dict) -> list[ToolResult]:
    results = []
    for key, (name, kind, report, parser) in TOOLS.items():
        cfg = policy.get("tools", {}).get(key, {})
        fail_at = cfg.get("fail_at")
        if fail_at is not None and fail_at not in RANK:
            raise ValueError(f"Nieznany próg fail_at={fail_at!r} dla {key}")
        tr = ToolResult(key, name, kind, report, fail_at, bool(cfg.get("required", True)))
        path = reports / report
        if not path.is_file():
            tr.status = "missing" if tr.required else "ok"
            tr.message = "brak raportu" + (" – skaner nie zadziałał" if tr.required else "")
            results.append(tr)
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            tr.findings = sorted(
                parser(data), key=lambda f: (-RANK[f.severity], f.rule, f.location)
            )
        except (ValueError, KeyError, TypeError, AttributeError) as exc:
            tr.status, tr.message = "error", f"nieczytelny raport: {exc}"
            results.append(tr)
            continue
        min_conf = (cfg.get("min_confidence") or "").upper()
        for f in tr.findings:
            above = fail_at is not None and RANK[f.severity] >= RANK[fail_at]
            confident = not min_conf or RANK.get(f.confidence, 0) >= RANK.get(min_conf, 0)
            f.blocking = above and confident
        if tr.blocking:
            tr.status = "blocked"
        results.append(tr)
    return results


def passed(results: list[ToolResult]) -> bool:
    return all(r.status == "ok" for r in results)


# --------------------------------------------------------------------------- raporty


def _md(text: str) -> str:
    return text.replace("|", "\\|").replace("<", "&lt;").replace(">", "&gt;")


def _md_code(text: str) -> str:
    # W `kodzie` encje HTML nie są dekodowane, więc escapujemy tylko | i `.
    return text.replace("|", "\\|").replace("`", "'")


def _threshold(tr: ToolResult) -> str:
    return f"≥ {tr.fail_at}" if tr.fail_at else "tylko raport"


def _status(tr: ToolResult) -> str:
    return {
        "ok": "✅ OK",
        "blocked": f"❌ {len(tr.blocking)} blok.",
        "missing": "⛔ brak raportu",
        "error": "⛔ błąd raportu",
    }[tr.status]


def _run_url() -> str | None:
    server, repo, run = (os.environ.get(k) for k in ("GITHUB_SERVER_URL", "GITHUB_REPOSITORY", "GITHUB_RUN_ID"))
    return f"{server}/{repo}/actions/runs/{run}" if server and repo and run else None


def _context() -> str:
    sha = os.environ.get("GITHUB_SHA", "")[:7]
    ref = os.environ.get("GITHUB_HEAD_REF") or os.environ.get("GITHUB_REF_NAME", "")
    return " · ".join(x for x in (f"`{ref}`" if ref else "", f"`{sha}`" if sha else "") if x)


def render_markdown(results: list[ToolResult], max_rows: int = 40) -> str:
    ok = passed(results)
    blocking = [f for r in results for f in r.blocking]
    other = [f for r in results for f in r.findings if not f.blocking]
    head = "✅ PRZEPUSZCZONO" if ok else "❌ ZABLOKOWANO"
    lines = ["<!-- devsecops-security-gate -->", f"## 🛡️ Security gate: {head}", ""]
    ctx = _context()
    if ctx:
        lines += [f"Zmiana: {ctx}", ""]
    lines += [
        "| Narzędzie | Rodzaj | 🟣 CRIT | 🔴 HIGH | 🟠 MED | 🟡 LOW | 🔵 INFO | Próg blokady | Wynik |",
        "|---|---|---:|---:|---:|---:|---:|---|---|",
    ]
    for r in results:
        c = r.counts()
        lines.append(
            f"| {r.name} | {r.kind} | {c['CRITICAL']} | {c['HIGH']} | {c['MEDIUM']} | "
            f"{c['LOW']} | {c['INFO']} | {_threshold(r)} | {_status(r)} |"
        )
    problems = [r for r in results if r.status in ("missing", "error")]
    if problems:
        lines += ["", "**Błędy skanerów (fail-closed):** " + "; ".join(f"{r.name}: {r.message}" for r in problems)]

    def table(items: list[Finding]) -> list[str]:
        out = ["| Ważność | Narzędzie | Reguła | Lokalizacja | Opis |", "|---|---|---|---|---|"]
        for f in items[:max_rows]:
            out.append(
                f"| {ICON[f.severity]} {f.severity} | {f.tool} ({f.category}) | `{_md_code(f.rule)}` | "
                f"`{_md_code(f.location)}` | {_md(f.title)} |"
            )
        if len(items) > max_rows:
            out.append(f"| … | | | | i {len(items) - max_rows} kolejnych – zob. raporty szczegółowe |")
        return out

    if blocking:
        lines += ["", f"### Problemy blokujące ({len(blocking)})", ""] + table(blocking)
    if other:
        lines += [
            "",
            f"<details><summary>Pozostałe ustalenia, nieblokujące ({len(other)})</summary>",
            "",
        ] + table(other) + ["", "</details>"]
    lines += [""]
    if ok:
        lines.append("Wszystkie skanery zakończyły pracę i żadne ustalenie nie przekracza progów z `security/policy.json`.")
    else:
        lines.append(
            "**Co dalej:** popraw kod i wypchnij nowy commit – pipeline uruchomi się ponownie. "
            "Fałszywe alarmy oznacz z uzasadnieniem (`# nosemgrep`, `# nosec`, `.trivyignore`, "
            "`security/zap-rules.tsv`)."
        )
    url = _run_url()
    lines.append("")
    lines.append(
        "Raporty szczegółowe (ZAP HTML, SARIF, JSON): artefakty przebiegu"
        + (f" – [otwórz przebieg]({url})" if url else " w katalogu `reports/`")
        + "."
    )
    return "\n".join(lines) + "\n"


HTML_STYLE = """
body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;margin:2rem auto;max-width:1100px;color:#1d2430;padding:0 1rem}
h1{margin-bottom:.25rem}.meta{color:#5b6574;margin-top:0}
.verdict{display:inline-block;padding:.4rem .9rem;border-radius:6px;font-weight:700;color:#fff}
.pass{background:#1a7f37}.fail{background:#b42318}
.wrap{overflow-x:auto}table{border-collapse:collapse;width:100%;margin:1rem 0;font-size:.9rem}
th,td{border-bottom:1px solid #d9dee5;padding:.4rem .5rem;text-align:left;vertical-align:top}
th{background:#f3f5f8}td.n{text-align:right}code{font-size:.85em}
.sev{font-weight:700;border-radius:4px;padding:.05rem .4rem;color:#fff;font-size:.8em}
.CRITICAL{background:#6e2594}.HIGH{background:#b42318}.MEDIUM{background:#c4560c}.LOW{background:#a37f00}.INFO{background:#3d6ea8}
.blk{color:#b42318;font-weight:700}
"""


def render_html(results: list[ToolResult]) -> str:
    e = html.escape
    ok = passed(results)
    now = dt.datetime.now().strftime("%Y-%m-%d %H:%M")
    rows = []
    for r in results:
        c = r.counts()
        cells = "".join(f"<td class=n>{c[s]}</td>" for s in reversed(SEVERITIES))
        rows.append(
            f"<tr><td>{e(r.name)}</td><td>{e(r.kind)}</td>{cells}"
            f"<td>{e(_threshold(r))}</td><td>{e(_status(r))}"
            f"{' – ' + e(r.message) if r.message else ''}</td></tr>"
        )
    findings = [f for r in results for f in r.findings]
    findings.sort(key=lambda f: (not f.blocking, -RANK[f.severity], f.tool))
    frows = "".join(
        f"<tr><td><span class='sev {f.severity}'>{f.severity}</span></td>"
        f"<td>{'<span class=blk>TAK</span>' if f.blocking else 'nie'}</td>"
        f"<td>{e(f.tool)}<br><small>{e(f.category)}</small></td><td><code>{e(f.rule)}</code></td>"
        f"<td><code>{e(f.location)}</code></td><td>{e(f.title)}</td></tr>"
        for f in findings
    )
    heads = "".join(f"<th>{s}</th>" for s in reversed(SEVERITIES))
    return f"""<!DOCTYPE html>
<html lang="pl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Security gate – raport zbiorczy</title>
<style>{HTML_STYLE}</style></head><body>
<h1>Security gate – raport zbiorczy</h1>
<p class="meta">Wygenerowano {e(now)} {e(_context().replace('`', ''))}</p>
<p><span class="verdict {'pass' if ok else 'fail'}">{'PRZEPUSZCZONO' if ok else 'ZABLOKOWANO'}</span></p>
<h2>Podsumowanie skanerów</h2>
<div class="wrap"><table><tr><th>Narzędzie</th><th>Rodzaj</th>{heads}<th>Próg blokady</th><th>Wynik</th></tr>{''.join(rows)}</table></div>
<h2>Ustalenia ({len(findings)}, w tym blokujących: {sum(f.blocking for f in findings)})</h2>
<div class="wrap"><table><tr><th>Ważność</th><th>Blokuje</th><th>Narzędzie</th><th>Reguła</th><th>Lokalizacja</th><th>Opis</th></tr>{frows}</table></div>
</body></html>
"""


def print_console(results: list[ToolResult]) -> None:
    print(f"{'Narzędzie':<10} {'Rodzaj':<20} " + " ".join(f"{s[:4]:>4}" for s in reversed(SEVERITIES)) + "  Wynik")
    for r in results:
        c = r.counts()
        print(f"{r.name:<10} {r.kind:<20} " + " ".join(f"{c[s]:>4}" for s in reversed(SEVERITIES)) + f"  {_status(r)} {r.message}")
    blocking = [f for r in results for f in r.blocking]
    if blocking:
        print(f"\nProblemy blokujące ({len(blocking)}):")
        for f in blocking:
            print(f"  [{f.severity:<8}] {f.tool:<9} {f.rule:<40} {f.location}  {f.title[:90]}")
    print("\nWYNIK: " + ("PRZEPUSZCZONO ✅" if passed(results) else "ZABLOKOWANO ❌"))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--reports", type=Path, default=Path("reports"), help="katalog z raportami skanerów")
    ap.add_argument("--policy", type=Path, default=Path("security/policy.json"), help="plik z progami blokady")
    ap.add_argument("--out", type=Path, help="katalog wyjściowy (domyślnie = --reports)")
    args = ap.parse_args(argv)

    try:
        policy = json.loads(args.policy.read_text(encoding="utf-8"))
        results = evaluate(args.reports, policy)
    except (OSError, ValueError) as exc:
        print(f"Błąd konfiguracji security gate: {exc}", file=sys.stderr)
        return 2

    out = args.out or args.reports
    out.mkdir(parents=True, exist_ok=True)
    (out / "summary.md").write_text(render_markdown(results), encoding="utf-8")
    (out / "summary.html").write_text(render_html(results), encoding="utf-8")
    (out / "summary.json").write_text(
        json.dumps(
            {
                "passed": passed(results),
                "tools": [
                    {**{k: v for k, v in asdict(r).items() if k != "findings"}, "counts": r.counts()}
                    for r in results
                ],
                "findings": [asdict(f) for r in results for f in r.findings],
            },
            ensure_ascii=False,
            indent=2,
        ),
        encoding="utf-8",
    )
    print_console(results)
    print(f"\nRaporty: {out / 'summary.md'}, {out / 'summary.html'}, {out / 'summary.json'}")
    return 0 if passed(results) else 1


if __name__ == "__main__":
    sys.exit(main())
