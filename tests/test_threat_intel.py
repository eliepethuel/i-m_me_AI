from backend.skills.threat_intel.skill import summarize_cve

SAMPLE = {
    "id": "CVE-2021-44228", "published": "2021-12-10T10:15:09.143", "lastModified": "2025-01-01T00:00:00",
    "vulnStatus": "Analyzed", "cisaExploitAdd": "2021-12-10", "cisaRequiredAction": "Apply updates.",
    "descriptions": [{"lang": "es", "value": "es"}, {"lang": "en", "value": "Log4j2 JNDI..."}],
    "metrics": {
        "cvssMetricV2": [{"type": "Primary", "baseSeverity": "HIGH",
                          "cvssData": {"version": "2.0", "baseScore": 9.3, "vectorString": "AV:N"}}],
        "cvssMetricV31": [{"type": "Secondary", "cvssData": {"version": "3.1", "baseScore": 9.0}},
                          {"type": "Primary", "cvssData": {"version": "3.1", "baseScore": 10.0,
                                                           "baseSeverity": "CRITICAL", "vectorString": "CVSS:3.1/AV:N"}}],
    },
    "weaknesses": [{"description": [{"value": "CWE-502"}, {"value": "NVD-CWE-Other"}]}],
    "references": [{"url": "https://a/patch", "tags": ["Patch"]}, {"url": "https://b/news", "tags": []}],
}


def test_summarize_picks_latest_primary_cvss():
    out = summarize_cve(SAMPLE)
    assert out["cvss"] == {"version": "3.1", "score": 10.0, "severity": "CRITICAL", "vector": "CVSS:3.1/AV:N"}
    assert out["description"] == "Log4j2 JNDI..."
    assert out["known_exploited"]["added"] == "2021-12-10"
    assert out["cwe"] == ["CWE-502"]
    assert out["fix_references"] == ["https://a/patch"]
    assert out["other_references"] == ["https://b/news"]


def test_summarize_without_score():
    out = summarize_cve({"id": "CVE-2099-0001", "descriptions": []})
    assert out["cvss"] is None and "known_exploited" not in out
