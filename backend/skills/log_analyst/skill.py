"""LOG-ANALYST : analyse déterministe de logs auth (sshd), nginx/apache et syslog."""
from __future__ import annotations

import re
from collections import Counter, defaultdict
from typing import Any
from urllib.parse import unquote_plus

from ..base import Skill, Tool, ToolContext

MAX_EVIDENCE = 3
BRUTE_FORCE_THRESHOLD = 5

# --- auth (sshd / sudo) ---------------------------------------------------------
_SSH_FAIL = re.compile(r"Failed (?:password|publickey) for (?:invalid user )?(\S+) from (\S+)")
_SSH_INVALID = re.compile(r"Invalid user (\S*) from (\S+)")
_SSH_OK = re.compile(r"Accepted (\w+) for (\S+) from (\S+)")
_SUDO = re.compile(r"sudo:\s+(\S+) : .*COMMAND=(.*)$")
_SUDO_FAIL = re.compile(r"sudo:.*(?:authentication failure|incorrect password|NOT in sudoers)")

# --- nginx / apache (format combined) ----------------------------------------------
_ACCESS = re.compile(
    r'^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+)[^"]*" (\d{3}) (\S+)(?: "([^"]*)" "([^"]*)")?')
_SCANNERS = re.compile(
    r"sqlmap|nikto|nmap|masscan|zgrab|nuclei|dirbuster|gobuster|wpscan|acunetix|nessus|hydra|"
    r"feroxbuster|ffuf|openvas|l9explore", re.I)
_WEB_ATTACKS = [
    ("Injection SQL", "high", re.compile(r"union(?:\+|%20|\s)+(?:all(?:\+|%20|\s)+)?select|(?:%27|')\s*(?:or|and)\s*(?:%27|'|\d)|sleep\(\d|information_schema|benchmark\(", re.I)),
    ("Traversée de répertoire", "high", re.compile(r"\.\./|\.\.%2f|%2e%2e[/%]|/etc/passwd|/proc/self|win\.ini", re.I)),
    ("XSS", "medium", re.compile(r"<script|%3cscript|javascript:|onerror\s*=|onload\s*=", re.I)),
    ("Injection de commande", "high", re.compile(r"(?:;|\||%3b|%7c|`|\$\()\s*(?:cat|wget|curl|bash|sh|nc|id|whoami|uname)\b|/bin/(?:ba)?sh", re.I)),
    ("Tentative Log4Shell (JNDI)", "critical", re.compile(r"\$\{jndi:|%24%7bjndi", re.I)),
    ("Recherche de fichiers sensibles", "medium", re.compile(r"/\.env\b|/\.git/|/\.aws/|wp-config\.php|/id_rsa|\.sql(?:\.gz)?\b|/backup|phpinfo|/\.htpasswd|/actuator/|/server-status", re.I)),
    ("Recherche de webshell / admin", "medium", re.compile(r"shell\.php|c99\.php|r57\.php|/cmd\.php|eval-stdin\.php|/phpmyadmin|/wp-login\.php|/xmlrpc\.php|/manager/html", re.I)),
]

# --- syslog générique ------------------------------------------------------------------
_SYSLOG_RULES = [
    ("Alerte d'intrusion sshd", "high", re.compile(r"POSSIBLE BREAK-IN ATTEMPT", re.I)),
    ("Téléchargement exécuté via cron/shell", "critical", re.compile(r"(?:curl|wget)[^|\n]*\|\s*(?:ba)?sh", re.I)),
    ("Création de compte ou changement de groupe", "medium", re.compile(r"\b(?:useradd|adduser)\b.*new user|usermod.*(?:sudo|wheel)|new user: name=", re.I)),
    ("Effacement de traces", "high", re.compile(r"history -c|rm\s+(?:-\w+\s+)*/var/log|unset HISTFILE|shred\s", re.I)),
    ("Crash / faute de segmentation", "low", re.compile(r"segfault|general protection fault", re.I)),
    ("Mémoire saturée (OOM killer)", "low", re.compile(r"Out of memory: Kill", re.I)),
    ("Refus pare-feu répétés", "info", re.compile(r"UFW BLOCK|iptables.*DROP|nft.*drop", re.I)),
    ("Refus SELinux / AppArmor", "low", re.compile(r'avc:\s+denied|apparmor="DENIED"', re.I)),
    ("Module noyau chargé", "medium", re.compile(r"insmod|modprobe.*(?:loaded|insert)|module verification failed", re.I)),
    ("Service en échec", "low", re.compile(r"systemd\[\d+\]: .*(?:Failed with result|failed to start)", re.I)),
]

_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def detect_type(lines: list[str]) -> str:
    sample = lines[:200]
    access = sum(1 for l in sample if _ACCESS.match(l))
    auth = sum(1 for l in sample if re.search(r"sshd|sudo:|pam_unix|Accepted |Failed password", l))
    if access >= max(3, len(sample) // 3):
        return "nginx"
    return "auth" if auth >= max(2, len(sample) // 5) else "syslog"


def _finding(severity: str, title: str, detail: str, evidence: list[str], count: int) -> dict[str, Any]:
    return {"severity": severity, "title": title, "detail": detail, "count": count,
            "evidence": [e[:300] for e in evidence[:MAX_EVIDENCE]]}


def analyze_auth(lines: list[str]) -> dict[str, Any]:
    fails: dict[str, list[str]] = defaultdict(list)
    users_tried: dict[str, set[str]] = defaultdict(set)
    invalid_users: Counter[str] = Counter()
    accepted: list[tuple[str, str, str, str]] = []
    sudo_cmds: list[str] = []
    sudo_fail: list[str] = []
    findings: list[dict[str, Any]] = []

    for line in lines:
        if m := _SSH_FAIL.search(line):
            fails[m[2]].append(line)
            users_tried[m[2]].add(m[1])
        elif m := _SSH_INVALID.search(line):
            invalid_users[m[1]] += 1
            users_tried[m[2]].add(m[1])
        elif m := _SSH_OK.search(line):
            accepted.append((m[1], m[2], m[3], line))
        elif _SUDO_FAIL.search(line):
            sudo_fail.append(line)
        elif m := _SUDO.search(line):
            sudo_cmds.append(line)

    brute = {ip: ls for ip, ls in fails.items() if len(ls) >= BRUTE_FORCE_THRESHOLD}
    for ip, ls in sorted(brute.items(), key=lambda kv: -len(kv[1])):
        findings.append(_finding(
            "high", f"Force brute SSH depuis {ip}",
            f"{len(ls)} échecs, {len(users_tried[ip])} comptes visés "
            f"({', '.join(sorted(users_tried[ip])[:8])}).", ls, len(ls)))
    for method, user, ip, line in accepted:
        if ip in brute:
            findings.append(_finding(
                "critical", f"Connexion RÉUSSIE après force brute : {user} depuis {ip}",
                f"{len(brute[ip])} échecs puis authentification acceptée ({method}). "
                "Compromission probable du compte.", [line], 1))
        elif user == "root":
            findings.append(_finding(
                "medium", f"Connexion root directe depuis {ip}",
                f"Méthode : {method}. La connexion root directe devrait être désactivée.", [line], 1))
    if sudo_fail:
        findings.append(_finding("medium", "Échecs sudo", "Tentatives d'élévation de privilèges refusées.",
                                 sudo_fail, len(sudo_fail)))
    risky = [l for l in sudo_cmds if re.search(
        r"COMMAND=.*(?:/bin/(?:ba)?sh|su\b|visudo|passwd|useradd|chmod \+s|/etc/shadow|nc |curl|wget)", l)]
    if risky:
        findings.append(_finding("medium", "Commandes sudo sensibles",
                                 "Shell, gestion de comptes ou téléchargement lancés via sudo.", risky, len(risky)))

    return {
        "stats": {
            "failed_logins": sum(len(v) for v in fails.values()),
            "successful_logins": len(accepted),
            "distinct_source_ips": len(set(fails) | {a[2] for a in accepted}),
            "top_failing_ips": Counter({ip: len(v) for ip, v in fails.items()}).most_common(10),
            "top_invalid_users": invalid_users.most_common(10),
            "sudo_commands": len(sudo_cmds),
        },
        "findings": findings,
        "iocs": {"ips": sorted(brute)},
    }


def analyze_access(lines: list[str]) -> dict[str, Any]:
    by_ip: Counter[str] = Counter()
    status: Counter[str] = Counter()
    errors_by_ip: Counter[str] = Counter()
    auth_fail_by_ip: Counter[str] = Counter()
    scanners: dict[str, list[str]] = defaultdict(list)
    attacks: dict[str, list[tuple[str, str]]] = defaultdict(list)
    attack_success: list[str] = []
    parsed = 0

    for line in lines:
        m = _ACCESS.match(line)
        if not m:
            continue
        parsed += 1
        ip, _, method, path, code, _, _, agent = m.groups()
        by_ip[ip] += 1
        status[code] += 1
        if code.startswith("4"):
            errors_by_ip[ip] += 1
        if code in ("401", "403"):
            auth_fail_by_ip[ip] += 1
        if agent and _SCANNERS.search(agent):
            scanners[ip].append(line)
        decoded = unquote_plus(path)   # les attaques arrivent encodées (%27, %2e%2e…)
        for title, _sev, pattern in _WEB_ATTACKS:
            if (pattern.search(path) or pattern.search(decoded)
                    or (agent and "jndi" in title.lower() and pattern.search(agent))):
                attacks[title].append((ip, line))
                if code.startswith("2"):
                    attack_success.append(line)

    findings: list[dict[str, Any]] = []
    severities = {t: s for t, s, _ in _WEB_ATTACKS}
    for title, hits in attacks.items():
        ips = Counter(ip for ip, _ in hits)
        findings.append(_finding(
            severities[title], title,
            f"{len(hits)} requêtes depuis {len(ips)} IP ({', '.join(ip for ip, _ in ips.most_common(5))}).",
            [l for _, l in hits], len(hits)))
    if attack_success:
        findings.append(_finding(
            "critical", "Requêtes d'attaque ayant reçu un code 2xx",
            "Le serveur a répondu avec succès à des requêtes malveillantes : vérifier si la ressource "
            "existe réellement et ce qui a été renvoyé.", attack_success, len(attack_success)))
    for ip, ls in scanners.items():
        findings.append(_finding("medium", f"Scanner automatisé depuis {ip}",
                                 "User-agent d'outil de scan reconnu.", ls, len(ls)))
    for ip, n in errors_by_ip.most_common(5):
        if n >= 20 and ip not in scanners:
            findings.append(_finding("medium", f"Rafale d'erreurs 4xx depuis {ip}",
                                     f"{n} réponses 4xx : énumération de chemins probable.", [], n))
    for ip, n in auth_fail_by_ip.most_common(5):
        if n >= 10:
            findings.append(_finding("high", f"Échecs d'authentification HTTP depuis {ip}",
                                     f"{n} réponses 401/403 : force brute ou credential stuffing possible.", [], n))

    bad_ips = {ip for hits in attacks.values() for ip, _ in hits} | set(scanners)
    return {
        "stats": {"parsed_requests": parsed, "unparsed_lines": len(lines) - parsed,
                  "distinct_ips": len(by_ip), "status_codes": dict(status.most_common()),
                  "top_ips": by_ip.most_common(10)},
        "findings": findings,
        "iocs": {"ips": sorted(bad_ips)},
    }


def analyze_syslog(lines: list[str]) -> dict[str, Any]:
    findings = []
    for title, severity, pattern in _SYSLOG_RULES:
        hits = [l for l in lines if pattern.search(l)]
        if hits:
            findings.append(_finding(severity, title, f"{len(hits)} ligne(s) correspondante(s).", hits, len(hits)))
    return {"stats": {"lines": len(lines)}, "findings": findings, "iocs": {"ips": []}}


def analyze(log_text: str, log_type: str = "auto") -> dict[str, Any]:
    lines = [l for l in log_text.splitlines() if l.strip()]
    if not lines:
        return {"error": "Log vide."}
    kind = detect_type(lines) if log_type == "auto" else log_type
    result = {"auth": analyze_auth, "nginx": analyze_access, "syslog": analyze_syslog}[kind](lines)
    if kind == "auth":   # un auth.log contient aussi des lignes système : règles génériques en plus
        result["findings"] += analyze_syslog(lines)["findings"]
    result["findings"].sort(key=lambda f: (_SEVERITY_ORDER[f["severity"]], -f["count"]))
    return {"log_type": kind, "total_lines": len(lines), **result}


def analyze_logs(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    return analyze(args["log_text"], args.get("log_type", "auto"))


SKILL = Skill(
    name="log_analyst",
    title="LOG-ANALYST",
    description="Analyse de logs (auth/sshd, nginx/apache, syslog) : anomalies, IOC, hypothèses d'incident.",
    system_prompt="""\
Dès que l'utilisateur colle un log, passe-le EN ENTIER à analyze_logs (ne le résume pas avant).
Le tool compte et détecte ; toi, tu racontes l'histoire : chronologie probable, ce qui est une
attaque de fond d'Internet sans conséquence, ce qui mérite une action immédiate.
Classe par gravité. Un finding « critical » (connexion réussie après force brute, attaque avec
réponse 2xx) passe avant tout et déclenche une recommandation de confinement.
Formule les hypothèses comme telles, avec ce qu'il faut vérifier pour les confirmer (autres logs,
commandes à lancer). Termine par les IOC à bloquer et les mesures de durcissement.""",
    tools=[
        Tool(
            name="analyze_logs",
            description="Analyse un extrait de log brut : statistiques, détections (force brute, "
                        "injections, scanners, effacement de traces…) avec lignes de preuve, et IOC. "
                        "Types : auth (sshd/sudo), nginx (format combined, valable pour apache), syslog.",
            input_schema={
                "type": "object",
                "properties": {
                    "log_text": {"type": "string", "description": "Contenu brut du log, lignes complètes."},
                    "log_type": {"type": "string", "enum": ["auto", "auth", "nginx", "syslog"],
                                 "description": "Laisser 'auto' sauf si la détection se trompe."},
                },
                "required": ["log_text"],
            },
            handler=analyze_logs,
        ),
    ],
)
