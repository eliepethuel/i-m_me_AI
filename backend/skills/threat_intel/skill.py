"""THREAT-INTEL : interroge la base publique NVD (NIST) pour les CVE."""
from __future__ import annotations

import re
from typing import Any

import httpx

from ...config import get_settings
from ..base import Skill, Tool, ToolContext

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.I)
_METRIC_KEYS = ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2")


def summarize_cve(cve: dict[str, Any], full: bool = True) -> dict[str, Any]:
    """Réduit un enregistrement NVD aux champs utiles (fonction pure, testable hors réseau)."""
    descriptions = {d["lang"]: d["value"] for d in cve.get("descriptions", [])}
    out: dict[str, Any] = {
        "id": cve.get("id"),
        "published": (cve.get("published") or "")[:10],
        "last_modified": (cve.get("lastModified") or "")[:10],
        "status": cve.get("vulnStatus"),
        "description": descriptions.get("en") or next(iter(descriptions.values()), ""),
    }
    for key in _METRIC_KEYS:   # version CVSS la plus récente disponible
        metrics = cve.get("metrics", {}).get(key)
        if metrics:
            primary = next((m for m in metrics if m.get("type") == "Primary"), metrics[0])
            data = primary.get("cvssData", {})
            out["cvss"] = {
                "version": data.get("version"),
                "score": data.get("baseScore"),
                "severity": data.get("baseSeverity") or primary.get("baseSeverity"),
                "vector": data.get("vectorString"),
            }
            break
    else:
        out["cvss"] = None   # pas encore noté par le NVD
    if cve.get("cisaExploitAdd"):   # catalogue CISA KEV : exploitation active constatée
        out["known_exploited"] = {
            "added": cve["cisaExploitAdd"],
            "required_action": cve.get("cisaRequiredAction"),
        }
    if full:
        out["cwe"] = sorted({d["value"] for w in cve.get("weaknesses", [])
                             for d in w.get("description", []) if d["value"].startswith("CWE-")})
        refs = cve.get("references", [])
        patches = [r["url"] for r in refs
                   if {"Patch", "Vendor Advisory", "Mitigation"} & set(r.get("tags", []))]
        out["fix_references"] = patches[:8]
        out["other_references"] = [r["url"] for r in refs if r["url"] not in patches][:5]
    return out


async def _query(params: dict[str, Any]) -> dict[str, Any]:
    key = get_settings().nvd_api_key
    headers = {"apiKey": key} if key else {}
    async with httpx.AsyncClient(timeout=30) as http:
        resp = await http.get(NVD_URL, params=params, headers=headers)
    if resp.status_code in (403, 429):
        return {"error": "Quota NVD atteint. Réessaie dans ~30 s ou configure NVD_API_KEY."}
    resp.raise_for_status()
    return resp.json()


async def cve_lookup(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    cve_id = args["cve_id"].strip().upper()
    if not _CVE_RE.match(cve_id):
        return {"error": "Identifiant invalide. Format attendu : CVE-AAAA-NNNN."}
    data = await _query({"cveId": cve_id})
    if "error" in data:
        return data
    items = data.get("vulnerabilities", [])
    if not items:
        return {"error": f"{cve_id} introuvable dans le NVD."}
    return summarize_cve(items[0]["cve"])


async def cve_search(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    limit = max(1, min(int(args.get("limit", 8)), 20))
    data = await _query({"keywordSearch": args["keyword"].strip(), "resultsPerPage": limit})
    if "error" in data:
        return data
    results = [summarize_cve(v["cve"], full=False) for v in data.get("vulnerabilities", [])]
    for r in results:
        r["description"] = r["description"][:300]
    return {"total_matches": data.get("totalResults", 0), "shown": len(results), "results": results}


SKILL = Skill(
    name="threat_intel",
    title="THREAT-INTEL",
    description="Recherche et synthèse de vulnérabilités (CVE/NVD) : score CVSS, exploitation connue, correctifs.",
    system_prompt="""\
Pour toute question sur une CVE ou un produit vulnérable, appelle cve_lookup (identifiant connu)
ou cve_search (mot-clé) : ne cite jamais un score CVSS de mémoire.
Synthèse attendue : ce que permet la faille, qui est exposé, score et vecteur CVSS expliqués en
clair, exploitation active (champ known_exploited = catalogue CISA KEV → priorité maximale),
correctif ou contournement, puis comment vérifier si l'on est touché.
Si cvss vaut null, la faille n'est pas encore notée par le NVD : dis-le.""",
    tools=[
        Tool(
            name="cve_lookup",
            description="Récupère la fiche NVD d'une CVE précise : description, score/vecteur CVSS, "
                        "CWE, présence au catalogue CISA KEV, liens de correctifs.",
            input_schema={
                "type": "object",
                "properties": {"cve_id": {"type": "string", "description": "Ex. CVE-2021-44228"}},
                "required": ["cve_id"],
            },
            handler=cve_lookup,
        ),
        Tool(
            name="cve_search",
            description="Cherche des CVE par mot-clé (produit, composant, type de faille) dans le NVD. "
                        "Renvoie une liste résumée ; utilise cve_lookup pour le détail d'une entrée.",
            input_schema={
                "type": "object",
                "properties": {
                    "keyword": {"type": "string", "description": "Ex. 'openssh 9.6' ou 'log4j'"},
                    "limit": {"type": "integer", "description": "Nombre de résultats (1-20, défaut 8)"},
                },
                "required": ["keyword"],
            },
            handler=cve_search,
        ),
    ],
)
