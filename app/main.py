"""Sklep DevSecOps – aplikacja demonstracyjna, cel skanów SAST i DAST.

Na gałęzi main jest wersja poprawiona. Wersję podatną tworzy łatka
demo/vulnerable.patch (zob. scripts/demo.sh). Dzięki temu na jednym
repozytorium można pokazać, jak pipeline wykrywa problem i blokuje zmianę.
"""

from __future__ import annotations

import os
import sqlite3
import subprocess
import tempfile
import traceback

from flask import Flask, g, render_template, request

DB_PATH = os.environ.get(
    "DB_PATH", os.path.join(tempfile.gettempdir(), "devsecops-demo.db")
)

PRODUCTS = [
    ("Klawiatura mechaniczna", 349.00),
    ("Mysz bezprzewodowa", 129.99),
    ("Monitor 27 cali", 1199.00),
    ("Router Wi-Fi 6", 459.00),
    ("Klucz sprzętowy FIDO2", 219.00),
    ("Dysk SSD 1 TB", 389.00),
]

app = Flask(__name__)
app.config["SECRET_KEY"] = "super-tajny-klucz-123"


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


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/health")
def health():
    return {"status": "ok"}


@app.route("/search")
def search():
    q = request.args.get("q", "")
    try:
        rows = (
            get_db()
            .execute(
                f"SELECT name, price FROM products WHERE name LIKE '%{q}%' ORDER BY name"
            )
            .fetchall()
        )
        error = None
    except sqlite3.Error:
        rows, error = [], traceback.format_exc()
    return render_template("search.html", q=q, rows=rows, error=error)


@app.route("/tools/ping")
def ping():
    host = request.args.get("host", "").strip()
    if not host:
        return render_template("ping.html")
    try:
        result = subprocess.run(
            f"ping -c 1 -W 1 {host}",
            shell=True,
            capture_output=True,
            text=True,
            timeout=5,
        )
        output = result.stdout + result.stderr
    except subprocess.TimeoutExpired:
        output = "Przekroczono czas oczekiwania."
    return render_template("ping.html", host=host, output=output)


init_db()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8000, debug=True)
