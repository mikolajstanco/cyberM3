"""Sklep DevSecOps – aplikacja demonstracyjna, cel skanów SAST i DAST.

Na gałęzi main jest wersja poprawiona. Wersję podatną tworzy łatka
demo/vulnerable.patch (zob. scripts/demo.sh). Dzięki temu na jednym
repozytorium można pokazać, jak pipeline wykrywa problem i blokuje zmianę.
"""

from __future__ import annotations

import ipaddress
import os
import secrets
import shutil
import sqlite3
# Bandit B404/B603: subprocess używany tylko w ping() – bez powłoki, na zwalidowanym adresie IP.
import subprocess  # nosec B404
import tempfile

from flask import Flask, g, render_template, request

DB_PATH = os.environ.get(
    "DB_PATH", os.path.join(tempfile.gettempdir(), "devsecops-demo.db")
)
PING_BIN = shutil.which("ping")
MAX_QUERY_LEN = 100

PRODUCTS = [
    ("Klawiatura mechaniczna", 349.00),
    ("Mysz bezprzewodowa", 129.99),
    ("Monitor 27 cali", 1199.00),
    ("Router Wi-Fi 6", 459.00),
    ("Klucz sprzętowy FIDO2", 219.00),
    ("Dysk SSD 1 TB", 389.00),
]

app = Flask(__name__)
# Klucz wyłącznie ze zmiennej środowiskowej; bez niej losowy klucz na czas życia procesu.
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY") or secrets.token_hex(32)

SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; "
        "object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "geolocation=(), camera=(), microphone=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Embedder-Policy": "require-corp",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Cache-Control": "no-store",
}


def init_db(path: str = DB_PATH) -> None:
    """Tworzy bazę SQLite z przykładowymi produktami (operacja idempotentna)."""
    with sqlite3.connect(path) as conn:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS products ("
            "id INTEGER PRIMARY KEY, name TEXT NOT NULL, price REAL NOT NULL)"
        )
        if conn.execute("SELECT COUNT(*) FROM products").fetchone()[0] == 0:
            conn.executemany(
                "INSERT INTO products (name, price) VALUES (?, ?)", PRODUCTS
            )


def get_db() -> sqlite3.Connection:
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
    return g.db


@app.teardown_appcontext
def close_db(_exc: BaseException | None) -> None:
    db = g.pop("db", None)
    if db is not None:
        db.close()


@app.after_request
def set_security_headers(response):
    for name, value in SECURITY_HEADERS.items():
        response.headers.setdefault(name, value)
    return response


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/health")
def health():
    return {"status": "ok"}


@app.route("/search")
def search():
    q = request.args.get("q", "").strip()[:MAX_QUERY_LEN]
    # Zapytanie parametryzowane: dane użytkownika nigdy nie trafiają do treści SQL.
    rows = (
        get_db()
        .execute(
            "SELECT name, price FROM products WHERE name LIKE ? ORDER BY name",
            (f"%{q}%",),
        )
        .fetchall()
    )
    return render_template("search.html", q=q, rows=rows)


@app.route("/tools/ping")
def ping():
    host = request.args.get("host", "").strip()
    if not host:
        return render_template("ping.html")
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        error = "Podaj poprawny adres IPv4 lub IPv6, np. 127.0.0.1."
        return render_template("ping.html", host=host, error=error), 400
    if PING_BIN is None:
        error = "Narzędzie ping nie jest dostępne na serwerze."
        return render_template("ping.html", host=host, error=error), 503
    # Lista argumentów bez powłoki + adres zwalidowany przez moduł ipaddress.
    cmd = [PING_BIN, "-c", "1", "-W", "1", str(address)]
    # Triage SAST: Semgrep nie uznaje ipaddress.ip_address() za sanitizer, więc zgłasza
    # wstrzyknięcie polecenia. Zweryfikowano ręcznie: fałszywy alarm (brak powłoki,
    # argument może być wyłącznie poprawnym adresem IP). Test: test_security_ping_*.
    # nosemgrep: python.flask.security.injection.subprocess-injection.subprocess-injection, python.lang.security.dangerous-subprocess-use.dangerous-subprocess-use
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=5, check=False)  # nosec B603
    return render_template(
        "ping.html", host=host, output=result.stdout + result.stderr
    )


init_db()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=8000)
