"""Skill WEB : parsing HTML (fonction pure), anti-SSRF, fetch et submit (transport simulé)."""
import asyncio

import httpx
import pytest

from backend.skills.base import ToolContext
from backend.skills.web import skill as web

CTX = ToolContext("admin", "c")

PAGE = """<!doctype html><html><head><title> Inscription — Démo </title></head>
<body><h1>Créer un compte</h1>
<script>var x = "<ignoré>";</script>
<form action="/register" method="post">
  <input type="text" name="username" required>
  <input type="email" name="email">
  <input type="password" name="password">
  <button>Valider</button>
</form>
<a href="/cgu">Conditions</a> <a href="https://autre.example/aide">Aide</a>
</body></html>"""


def test_parse_html_extracts_title_form_links_text():
    out = web.parse_html(PAGE, "https://demo.example/signup")
    assert out["title"] == "Inscription — Démo"
    assert len(out["forms"]) == 1
    form = out["forms"][0]
    assert form["method"] == "POST" and form["action"] == "https://demo.example/register"
    names = {f["name"] for f in form["fields"]}
    assert names == {"username", "email", "password"}
    assert next(f for f in form["fields"] if f["name"] == "username")["required"] is True
    urls = {l["url"] for l in out["links"]}
    assert "https://demo.example/cgu" in urls and "https://autre.example/aide" in urls
    assert "Créer un compte" in out["text"] and "ignoré" not in out["text"]   # script retiré


def test_check_public_host_rejects_scheme_and_internal(monkeypatch):
    assert web._check_public_host("ftp://x")[1]   # mauvais schéma
    assert web._check_public_host("https://")[1]   # hôte absent

    def fake_resolve(host, *a, **k):
        table = {"interne.test": "10.0.0.5", "local.test": "127.0.0.1", "public.test": "93.184.216.34"}
        return [(0, 0, 0, "", (table[host], 0))]

    monkeypatch.setattr(web.socket, "getaddrinfo", fake_resolve)
    assert web._check_public_host("http://interne.test/admin")[1]   # IP privée refusée
    assert web._check_public_host("http://local.test/")[1]          # loopback refusé
    assert web._check_public_host("https://public.test/")[1] is None  # IP publique acceptée


def _mock(monkeypatch, handler):
    monkeypatch.setattr(web, "_check_public_host", lambda url: (httpx.URL(url).host, None))
    monkeypatch.setattr(web, "TEST_TRANSPORT", httpx.MockTransport(handler))


def test_web_fetch_reads_public_page(monkeypatch):
    _mock(monkeypatch, lambda req: httpx.Response(200, headers={"content-type": "text/html"}, text=PAGE))
    out = asyncio.run(web.web_fetch({"url": "https://demo.example/signup"}, CTX))
    assert out["status"] == 200 and out["title"] == "Inscription — Démo"
    assert out["forms"][0]["fields"][0]["name"] == "username"


def test_web_fetch_reports_redirect_without_following(monkeypatch):
    _mock(monkeypatch, lambda req: httpx.Response(301, headers={"location": "https://demo.example/x"}))
    out = asyncio.run(web.web_fetch({"url": "https://demo.example/old"}, CTX))
    assert out["status"] == 301 and out["redirect_to"] == "https://demo.example/x"


def test_web_submit_posts_fields(monkeypatch):
    seen = {}

    def handler(req):
        seen["method"] = req.method
        seen["body"] = req.content.decode()
        return httpx.Response(200, headers={"content-type": "text/html"}, text="<title>ok</title><p>Bienvenue</p>")

    _mock(monkeypatch, handler)
    out = asyncio.run(web.web_submit(
        {"url": "https://demo.example/register", "fields": {"username": "elie", "email": "e@x.example"}}, CTX))
    assert seen["method"] == "POST" and "username=elie" in seen["body"]
    assert out["submitted"] and out["status"] == 200 and "Bienvenue" in out["response_excerpt"]
