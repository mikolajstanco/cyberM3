"""Testy funkcjonalne i regresyjne testy bezpieczeństwa.

Testy z prefiksem test_security_ utrwalają poprawki podatności wykrytych
przez SAST/DAST: jeśli ktoś przywróci podatny kod, pipeline to wychwyci
także na etapie testów jednostkowych.
"""

import pytest

from app.main import app


@pytest.fixture()
def client():
    app.config.update(TESTING=True)
    with app.test_client() as c:
        yield c


def test_health(client):
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.get_json() == {"status": "ok"}


def test_index_links(client):
    html = client.get("/").get_data(as_text=True)
    assert "/search" in html
    assert "/tools/ping" in html


def test_search_finds_device(client):
    html = client.get("/search", query_string={"q": "NAS"}).get_data(as_text=True)
    assert "Serwer plików NAS" in html
    assert "/tools/ping?host=192.0.2.20" in html
    assert "Router" not in html


def test_search_empty_query_lists_all(client):
    html = client.get("/search").get_data(as_text=True)
    assert html.count("<tr><td>") == 6


def test_ping_form_renders(client):
    resp = client.get("/tools/ping")
    assert resp.status_code == 200
    assert 'name="host"' in resp.get_data(as_text=True)


@pytest.mark.parametrize(
    "payload",
    [
        "zzz' OR 1=1 --",
        "zzz' UNION SELECT sqlite_version(), 0 --",
        "'",
    ],
)
def test_security_sql_injection_is_not_executed(client, payload):
    resp = client.get("/search", query_string={"q": payload})
    html = resp.get_data(as_text=True)
    assert resp.status_code == 200
    assert "Brak wyników." in html
    assert "OperationalError" not in html


def test_security_search_output_is_escaped(client):
    payload = "<script>alert(1)</script>"
    html = client.get("/search", query_string={"q": payload}).get_data(as_text=True)
    assert payload not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html


@pytest.mark.parametrize(
    "payload", ["127.0.0.1; id", "127.0.0.1 && cat /etc/passwd", "$(id)", "example.com"]
)
def test_security_ping_rejects_non_ip_input(client, payload):
    resp = client.get("/tools/ping", query_string={"host": payload})
    assert resp.status_code == 400
    assert "uid=" not in resp.get_data(as_text=True)


@pytest.mark.parametrize(
    "header",
    [
        "Content-Security-Policy",
        "X-Content-Type-Options",
        "X-Frame-Options",
        "Referrer-Policy",
    ],
)
def test_security_headers_present(client, header):
    assert header in client.get("/").headers


def test_security_secret_key_not_hardcoded():
    assert len(app.config["SECRET_KEY"]) >= 32
    assert app.config["SECRET_KEY"] != "super-tajny-klucz-123"
