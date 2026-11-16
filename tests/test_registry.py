"""Chargement dynamique des skills, labs isolés, export de rapport."""
from fastapi.testclient import TestClient

from backend.main import app
from backend.skills.base import Registry, ToolContext
from backend.skills.red_team_edu.skill import LABS, attack_technique, generate_lab

CTX = ToolContext("admin", "c")
EXPECTED = {"threat_intel", "log_analyst", "code_audit", "hardening", "red_team_edu",
            "incident_response", "soc_eng_awareness", "crypto_hygiene", "report", "memory", "web"}


def test_all_skills_load():
    reg = Registry().load_all()
    assert set(reg.skills) == EXPECTED
    # Tous les skills sont désormais fonctionnels (plus aucun squelette).
    ready = {n for n, s in reg.skills.items() if s.status == "ready"}
    assert ready == EXPECTED
    for definition in reg.api_tools():
        assert definition["input_schema"]["type"] == "object" and definition["description"]


def test_only_declared_active_tool():
    reg = Registry().load_all()
    active = [t.name for s in reg.skills.values() for t in s.tools if t.requires_authorized_target]
    assert active == ["check_http_security"]


def test_red_team_tools_take_no_target():
    reg = Registry().load_all()
    for tool in reg.skills["red_team_edu"].tools:
        props = set(tool.input_schema["properties"])
        assert not props & {"target", "host", "url", "ip"}


def test_every_lab_is_bound_to_loopback():
    for key in LABS:
        for level in ("debutant", "intermediaire", "avance"):
            lab = generate_lab({"topic": key, "difficulty": level}, CTX)
            assert lab["objectives"] and "127.0.0.1" in lab["docker_compose"]
            assert "0.0.0.0" not in lab["docker_compose"]
    assert generate_lab({"topic": "inconnu"}, CTX)["match"] == "none"


def test_attack_technique_lookup():
    assert attack_technique({"query": "T1566"}, CTX)["name"] == "Phishing"
    assert attack_technique({"query": "ransomware"}, CTX)["id"] == "T1486"
    card = attack_technique({"query": "t1110"}, CTX)
    assert card["detection"] and card["mitigations"] and "keywords" not in card
    assert attack_technique({"query": "zzz"}, CTX)["match"] == "none"


def test_report_export_and_download(tmp_path, monkeypatch):
    from backend import main
    from backend.skills.report import skill as report
    monkeypatch.setattr(report, "REPORTS_DIR", tmp_path)
    monkeypatch.setattr(main, "REPORTS", tmp_path)
    out = report.export_report({"title": "Audit ../../SSH été", "markdown": "# Rapport\nok"}, CTX)
    assert out["filename"].endswith("-audit-ssh-ete.md") and "/" not in out["filename"]
    with TestClient(app) as client:
        assert client.get(out["download_url"]).status_code == 401
        client.post("/api/login", json={"username": "admin", "password": "correct-password",
                                        "master_key": "correct-master-key"})
        res = client.get(out["download_url"])
        assert res.status_code == 200 and res.text == "# Rapport\nok"
