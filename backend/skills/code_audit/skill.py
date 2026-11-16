"""CODE-AUDIT : SAST léger par règles + dépendances vulnérables via la base publique OSV.dev."""
from __future__ import annotations

import json
import re
from typing import Any

import httpx

from ..base import Skill, Tool, ToolContext

OSV_BATCH = "https://api.osv.dev/v1/querybatch"

# (id, gravité, titre, CWE, regex, conseil)
_I = re.I
RULES: list[tuple[str, str, str, str, re.Pattern[str], str]] = [
    ("SQLI", "high", "Injection SQL probable (requête construite par concaténation)", "CWE-89",
     re.compile(r"""^(?=.*\b(?:SELECT\b.+\bFROM|INSERT\s+INTO|UPDATE\b.+\bSET|DELETE\s+FROM)\b)(?=.*(?:["']\s*\+|\+\s*["']|["']\s*%\s*[\w(]|\.format\s*\(|\bf["'].*\{|\$\{|["']\s*\.\s*\$|\$_(?:GET|POST|REQUEST|COOKIE)))""", _I),
     "Utiliser des requêtes paramétrées (placeholders) ; ne jamais interpoler une entrée dans le SQL."),
    ("CMDI", "high", "Injection de commande possible", "CWE-78",
     re.compile(r"""os\.system\s*\(|os\.popen\s*\(|subprocess\.\w+\([^)\n]*shell\s*=\s*True|child_process\.exec(?:Sync)?\s*\(|\b(?:shell_exec|passthru|system|proc_open|popen)\s*\(\s*[^)'"]*\$|Runtime\.getRuntime\(\)\.exec"""),
     "Passer les arguments sous forme de liste sans shell ; valider l'entrée par liste blanche."),
    ("EVAL", "high", "Exécution de code dynamique", "CWE-95",
     re.compile(r"""(?<![\w.])(?:eval|exec)\s*\((?!\s*["'][^"'\n]*["']\s*\))|new Function\s*\(|\bassert\s*\(\s*\$_"""),
     "Supprimer eval/exec ; utiliser un parseur dédié (json, ast.literal_eval)."),
    ("XSS", "high", "XSS : sortie non échappée dans le DOM ou le HTML", "CWE-79",
     re.compile(r"""\.innerHTML\s*\+?=(?!\s*["'`][^"'`$\n]*["'`]\s*;?\s*$)|\.outerHTML\s*=|document\.write(?:ln)?\s*\(|dangerouslySetInnerHTML|\|\s*safe\b|\{!!.*!!\}|v-html\s*=|echo\s+[^;\n]*\$_(?:GET|POST|REQUEST|COOKIE)|\bmark_safe\s*\(""", re.M),
     "Échapper selon le contexte (textContent, moteur de templates en auto-escape) ; ajouter une CSP."),
    ("DESER", "high", "Désérialisation non sûre", "CWE-502",
     re.compile(r"""pickle\.loads?\s*\(|cPickle\.loads?\s*\(|yaml\.load\s*\((?![^)\n]*Loader\s*=\s*(?:yaml\.)?SafeLoader)|marshal\.loads\s*\(|\bunserialize\s*\(\s*\$|ObjectInputStream\s*\(|jsonpickle\.decode"""),
     "Ne jamais désérialiser une donnée non fiable ; yaml.safe_load, JSON, ou signature préalable."),
    ("PATH", "medium", "Chemin de fichier contrôlé par l'utilisateur", "CWE-22",
     re.compile(r"""open\s*\([^)\n]*(?:request\.|params|argv|input\()|(?:include|require)(?:_once)?\s*\(?\s*\$_(?:GET|POST|REQUEST)|send_file\s*\([^)\n]*request\.|readFile(?:Sync)?\s*\([^)\n]*req\.""", _I),
     "Résoudre le chemin puis vérifier qu'il reste sous le répertoire autorisé ; refuser « .. »."),
    ("SSRF", "medium", "Requête sortante vers une URL fournie par l'utilisateur", "CWE-918",
     re.compile(r"""(?:requests|httpx|urllib\.request|axios|fetch)\s*(?:\.\w+)?\s*\([^)\n]*(?:request\.(?:args|form|GET|POST|json)|req\.(?:query|body|params))""", _I),
     "Liste blanche d'hôtes ; bloquer les plages internes et l'adresse de métadonnées cloud."),
    ("SECRET_AWS", "critical", "Clé d'accès AWS en dur", "CWE-798",
     re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
     "Révoquer la clé immédiatement, puis la charger depuis un coffre ou une variable d'environnement."),
    ("SECRET_KEY", "critical", "Clé privée embarquée dans le code", "CWE-798",
     re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY"),
     "Retirer la clé du dépôt, la régénérer, purger l'historique git."),
    ("SECRET_TOKEN", "critical", "Jeton d'API en dur", "CWE-798",
     re.compile(r"\b(?:ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{40,}|sk-(?:ant-|proj-)?[A-Za-z0-9_-]{24,}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{35}|glpat-[A-Za-z0-9_-]{20})"),
     "Révoquer le jeton, le régénérer, le charger depuis l'environnement."),
    ("SECRET_GENERIC", "high", "Mot de passe ou secret en dur", "CWE-798",
     re.compile(r"""\b(?:password|passwd|pwd|secret|api_?key|token|auth_?key|private_?key|secret_?key)\b["']?\s*[:=]\s*["'](?!\s*["'])(?![^"'\n]*(?:\$\{|%s|\{\{|<|xxx|changeme|example|your[_-]))[^"'\n]{6,}["']""", _I),
     "Sortir le secret du code : variable d'environnement ou gestionnaire de secrets."),
    ("WEAK_HASH", "medium", "Algorithme de hachage faible", "CWE-327",
     re.compile(r"""hashlib\.(?:md5|sha1)\s*\(|\b(?:md5|sha1)\s*\(\s*\$|MessageDigest\.getInstance\(\s*["'](?:MD5|SHA-?1)["']|createHash\(\s*["'](?:md5|sha1)["']""", _I),
     "SHA-256 minimum pour l'intégrité ; Argon2id / scrypt / bcrypt pour les mots de passe."),
    ("WEAK_CRYPTO", "medium", "Chiffrement faible ou mode ECB", "CWE-327",
     re.compile(r"""\b(?:DES|RC4|Blowfish)\b\.new|MODE_ECB|["'](?:DES|RC4|AES/ECB)[/"']|createCipher\(\s*["']""", _I),
     "AES-256-GCM ou ChaCha20-Poly1305, avec un nonce unique par message."),
    ("WEAK_RANDOM", "medium", "Aléa non cryptographique pour une valeur sensible", "CWE-338",
     re.compile(r"""(?:token|secret|password|otp|session|nonce|salt)\w*\s*=\s*[^#\n]*(?:\brandom\.(?:random|randint|choice)|Math\.random|\brand\(|mt_rand)""", _I),
     "Utiliser le module secrets (Python), crypto.randomBytes (Node), random_bytes (PHP)."),
    ("TLS_OFF", "high", "Vérification TLS désactivée", "CWE-295",
     re.compile(r"""verify\s*=\s*False|rejectUnauthorized\s*:\s*false|CURLOPT_SSL_VERIFYPEER\s*,\s*(?:false|0)|InsecureSkipVerify\s*:\s*true|_create_unverified_context|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["']?0""", _I),
     "Réactiver la vérification ; ajouter l'autorité interne au magasin de confiance si besoin."),
    ("DEBUG_ON", "medium", "Mode debug activé", "CWE-489",
     re.compile(r"""\bdebug\s*=\s*True\b|\bDEBUG\s*=\s*True\b|app\.run\([^)\n]*debug\s*=\s*True|display_errors\s*=\s*(?:On|1)"""),
     "Désactiver le debug en production (console interactive et traces exposées)."),
    ("JWT_NONE", "high", "Vérification JWT désactivée ou algorithme « none »", "CWE-347",
     re.compile(r"""verify_signature["']?\s*:\s*False|algorithms\s*=\s*\[[^\]]*["']none["']|jwt\.decode\([^)\n]*verify\s*=\s*False""", _I),
     "Toujours vérifier la signature avec une liste d'algorithmes explicite."),
    ("CORS_ANY", "low", "CORS ouvert à toutes les origines", "CWE-942",
     re.compile(r"""Access-Control-Allow-Origin["']?\s*[,:]\s*["']\*|allow_origins\s*=\s*\[\s*["']\*["']|origin\s*:\s*["']\*["']|origin\s*:\s*true""", _I),
     "Restreindre aux origines connues, surtout si les cookies sont autorisés."),
    ("BIND_ALL", "low", "Service exposé sur toutes les interfaces", "CWE-668",
     re.compile(r"""host\s*=\s*["']0\.0\.0\.0["']|listen\(\s*\d+\s*,\s*["']0\.0\.0\.0["']"""),
     "Écouter sur 127.0.0.1 derrière un reverse proxy, sauf besoin explicite."),
    ("TEMPFILE", "low", "Fichier temporaire non sûr", "CWE-377",
     re.compile(r"""tempfile\.mktemp\s*\(|["']/tmp/[\w.-]+["']"""),
     "Utiliser tempfile.mkstemp / NamedTemporaryFile."),
]
_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
_SECRET_RULES = {"SECRET_AWS", "SECRET_KEY", "SECRET_TOKEN", "SECRET_GENERIC"}
_COMMENT = re.compile(r"^\s*(?:#|//|\*|/\*|<!--)")


def _mask(line: str) -> str:
    """Masque la valeur d'un secret : le rapport ne doit pas le recopier en clair."""
    return re.sub(r"""(["'])([^"'\n]{4})[^"'\n]{2,}\1""", r"\1\2********\1", line)


def scan(code: str) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    lines = code.splitlines()
    for number, line in enumerate(lines, 1):
        if len(line) > 2000:
            continue   # ligne minifiée : hors périmètre d'un SAST par règles
        for rule_id, severity, title, cwe, pattern, advice in RULES:
            if not pattern.search(line):
                continue
            if _COMMENT.match(line) and rule_id not in _SECRET_RULES:
                continue   # un secret reste un secret, même en commentaire
            shown = line.strip()[:240]
            findings.append({"rule": rule_id, "severity": severity, "title": title, "cwe": cwe,
                             "line": number, "code": _mask(shown) if rule_id in _SECRET_RULES else shown,
                             "fix": advice})
    findings.sort(key=lambda f: (_ORDER[f["severity"]], f["line"]))
    counts: dict[str, int] = {}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    return {
        "lines_scanned": len(lines), "findings_count": len(findings), "by_severity": counts,
        "findings": findings[:80], "truncated": len(findings) > 80,
        "limits": "Analyse par motifs, ligne par ligne : pas de suivi de flux de données. "
                  "Faux positifs et faux négatifs possibles ; chaque point est à confirmer à la lecture.",
    }


# --- dépendances --------------------------------------------------------------------

_REQ = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*==\s*([A-Za-z0-9.+!_-]+)")


def parse_manifest(manifest: str, ecosystem: str) -> tuple[list[tuple[str, str]], list[str]]:
    """Renvoie (paquets à version exacte, entrées ignorées car sans version exacte)."""
    pinned: list[tuple[str, str]] = []
    skipped: list[str] = []
    if ecosystem == "npm":
        try:
            data = json.loads(manifest)
        except json.JSONDecodeError:
            return [], ["package.json illisible (JSON invalide)"]
        for section in ("dependencies", "devDependencies"):
            for name, spec in (data.get(section) or {}).items():
                version = str(spec).lstrip("^~=v ")
                if re.fullmatch(r"\d+\.\d+\.\d+[\w.+-]*", version):
                    pinned.append((name, version))   # ^ et ~ : on teste la version plancher
                else:
                    skipped.append(f"{name}@{spec}")
        return pinned, skipped
    for raw in manifest.splitlines():
        line = raw.split("#")[0].strip()
        if not line or line.startswith("-"):
            continue
        if m := _REQ.match(line):
            pinned.append((m[1], m[2]))
        else:
            skipped.append(line)
    return pinned, skipped


async def check_dependencies(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    ecosystem = args["ecosystem"]
    pinned, skipped = parse_manifest(args["manifest"], ecosystem)
    if not pinned:
        return {"error": "Aucune dépendance à version exacte trouvée.", "skipped": skipped[:30]}
    pinned = pinned[:200]
    queries = [{"package": {"name": n, "ecosystem": "PyPI" if ecosystem == "pypi" else "npm"},
                "version": v} for n, v in pinned]
    async with httpx.AsyncClient(timeout=30) as http:
        resp = await http.post(OSV_BATCH, json={"queries": queries})
        resp.raise_for_status()
        results = resp.json().get("results", [])
        vulnerable = []
        for (name, version), result in zip(pinned, results):
            ids = [v["id"] for v in result.get("vulns", [])]
            if not ids:
                continue
            details = []
            for vuln_id in ids[:5]:   # détail des 5 premières par paquet
                d = (await http.get(f"https://api.osv.dev/v1/vulns/{vuln_id}")).json()
                fixed = sorted({e["fixed"] for a in d.get("affected", [])
                                if a.get("package", {}).get("name", "").lower() == name.lower()
                                for r in a.get("ranges", []) for e in r.get("events", []) if "fixed" in e})
                details.append({
                    "id": vuln_id,
                    "aliases": [a for a in d.get("aliases", []) if a.startswith("CVE-")][:3],
                    "summary": (d.get("summary") or d.get("details", ""))[:200],
                    "severity": (d.get("database_specific") or {}).get("severity"),
                    "fixed_in": fixed,
                })
            vulnerable.append({"package": name, "version": version,
                               "vulnerability_count": len(ids), "vulnerabilities": details})
    return {"ecosystem": ecosystem, "checked": len(pinned), "vulnerable_packages": len(vulnerable),
            "vulnerable": vulnerable, "skipped_unpinned": skipped[:30]}


def scan_code(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    return scan(args["code"])


SKILL = Skill(
    name="code_audit",
    title="CODE-AUDIT",
    description="SAST léger : injections, XSS, secrets en dur, crypto faible, et dépendances vulnérables (OSV).",
    system_prompt="""\
Quand l'utilisateur fournit du code, appelle scan_code avec le code complet. Quand il fournit un
requirements.txt ou un package.json, appelle check_dependencies.
Le scanner fonctionne par motifs : relis chaque finding dans son contexte et écarte explicitement
les faux positifs en disant pourquoi. Ajoute ce que le scanner ne peut pas voir (logique métier,
contrôle d'accès manquant, flux de données entre fonctions) en le signalant comme analyse manuelle.
Pour chaque faille confirmée : pourquoi c'est exploitable, puis le code corrigé.
Un secret détecté = le considérer comme compromis : révocation d'abord, nettoyage ensuite.
Ne recopie jamais un secret en clair dans ta réponse.""",
    tools=[
        Tool(
            name="scan_code",
            description="Analyse statique par règles d'un extrait de code (Python, JS/TS, PHP, Java, Go…) : "
                        "injection SQL/commande, eval, XSS, désérialisation, traversée de chemin, SSRF, "
                        "secrets en dur, crypto faible, TLS désactivé, debug, JWT, CORS. "
                        "Renvoie ligne, CWE et correctif pour chaque point.",
            input_schema={
                "type": "object",
                "properties": {"code": {"type": "string", "description": "Code source complet à analyser."}},
                "required": ["code"],
            },
            handler=scan_code,
        ),
        Tool(
            name="check_dependencies",
            description="Vérifie les dépendances d'un requirements.txt (pypi) ou d'un package.json (npm) "
                        "contre la base publique OSV.dev. Seuls les noms et versions de paquets sont envoyés.",
            input_schema={
                "type": "object",
                "properties": {
                    "manifest": {"type": "string", "description": "Contenu du fichier de dépendances."},
                    "ecosystem": {"type": "string", "enum": ["pypi", "npm"]},
                },
                "required": ["manifest", "ecosystem"],
            },
            handler=check_dependencies,
        ),
    ],
)
