"""HARDENING : audit de configurations (sshd, nginx, pare-feu) façon CIS Benchmark,
plus un tool ACTIF (check_http_security) soumis au garde-fou de cible déclarée."""
from __future__ import annotations

import asyncio
import re
import socket
import ssl
from datetime import datetime, timezone
from typing import Any

import httpx

from ...agent.guardrails import forbidden_address, normalize_target
from ..base import Skill, Tool, ToolContext

_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _f(severity: str, title: str, current: str, recommended: str, why: str) -> dict[str, str]:
    return {"severity": severity, "title": title, "current": current,
            "recommended": recommended, "why": why}


def _active_lines(text: str) -> list[str]:
    return [l.split("#")[0].strip() for l in text.splitlines() if l.split("#")[0].strip()]


# --- SSH ---------------------------------------------------------------------------
_WEAK_SSH_ALGOS = re.compile(
    r"\b(?:\S*-cbc|arcfour\S*|3des\S*|hmac-md5\S*|hmac-sha1(?:-96)?(?:-etm@openssh\.com)?|umac-64\S*|"
    r"diffie-hellman-group1-sha1|diffie-hellman-group14-sha1|diffie-hellman-group-exchange-sha1|ssh-dss)\b", re.I)


def audit_ssh(text: str) -> list[dict[str, str]]:
    conf: dict[str, str] = {}
    for line in _active_lines(text):
        parts = line.split(None, 1)
        if len(parts) == 2 and parts[0].lower() != "match":
            conf.setdefault(parts[0].lower(), parts[1].strip())   # sshd : la 1re occurrence gagne
    get = lambda key: conf.get(key.lower())
    shown = lambda key: f"{key} {get(key)}" if get(key) is not None else f"{key} absent (valeur par défaut)"
    out: list[dict[str, str]] = []

    def number(key: str, default: int) -> int:
        match = re.match(r"\d+", get(key) or "")
        return int(match.group()) if match else default

    if (get("Protocol") or "2").strip() != "2":
        out.append(_f("critical", "Protocole SSH v1 autorisé", shown("Protocol"), "Protocol 2",
                      "SSHv1 est cassé cryptographiquement."))
    if (get("PermitEmptyPasswords") or "no").lower() == "yes":
        out.append(_f("critical", "Mots de passe vides acceptés", shown("PermitEmptyPasswords"),
                      "PermitEmptyPasswords no", "Un compte sans mot de passe devient accessible à distance."))
    root = (get("PermitRootLogin") or "prohibit-password").lower()
    if root == "yes":
        out.append(_f("high", "Connexion root directe autorisée", shown("PermitRootLogin"),
                      "PermitRootLogin no", "Cible n°1 de la force brute ; aucune traçabilité individuelle."))
    elif root != "no":
        out.append(_f("low", "Connexion root par clé encore possible", shown("PermitRootLogin"),
                      "PermitRootLogin no", "Préférer un compte nominatif + sudo."))
    if (get("PasswordAuthentication") or "yes").lower() == "yes":
        out.append(_f("high", "Authentification par mot de passe active", shown("PasswordAuthentication"),
                      "PasswordAuthentication no\nKbdInteractiveAuthentication no",
                      "Expose à la force brute ; imposer les clés (ed25519)."))
    if (get("PubkeyAuthentication") or "yes").lower() == "no":
        out.append(_f("medium", "Authentification par clé désactivée", shown("PubkeyAuthentication"),
                      "PubkeyAuthentication yes", "La clé est la méthode la plus robuste."))
    if (get("HostbasedAuthentication") or "no").lower() == "yes":
        out.append(_f("high", "Authentification par hôte activée", shown("HostbasedAuthentication"),
                      "HostbasedAuthentication no", "Fait confiance à une machine entière, usurpable."))
    if (get("IgnoreRhosts") or "yes").lower() == "no":
        out.append(_f("high", "Fichiers .rhosts pris en compte", shown("IgnoreRhosts"), "IgnoreRhosts yes",
                      "Mécanisme de confiance obsolète et contournable."))
    if (get("PermitUserEnvironment") or "no").lower() == "yes":
        out.append(_f("medium", "Variables d'environnement utilisateur acceptées", shown("PermitUserEnvironment"),
                      "PermitUserEnvironment no", "Permet de contourner des restrictions (LD_PRELOAD)."))
    if number("MaxAuthTries", 6) > 4:
        out.append(_f("low", "Trop de tentatives par connexion", shown("MaxAuthTries"), "MaxAuthTries 3",
                      "Limite le nombre d'essais par session."))
    if number("LoginGraceTime", 120) > 60 or number("LoginGraceTime", 120) == 0:
        out.append(_f("low", "Délai de connexion trop long", shown("LoginGraceTime"), "LoginGraceTime 30",
                      "Réduit l'exposition aux connexions non authentifiées en attente."))
    if number("ClientAliveInterval", 0) == 0:
        out.append(_f("low", "Pas de coupure des sessions inactives", shown("ClientAliveInterval"),
                      "ClientAliveInterval 300\nClientAliveCountMax 2", "Une session oubliée reste exploitable."))
    if (get("X11Forwarding") or "no").lower() == "yes":
        out.append(_f("low", "Redirection X11 activée", shown("X11Forwarding"), "X11Forwarding no",
                      "Surface d'attaque inutile sur un serveur."))
    if (get("AllowTcpForwarding") or "yes").lower() == "yes":
        out.append(_f("low", "Tunnels TCP autorisés", shown("AllowTcpForwarding"), "AllowTcpForwarding no",
                      "Permet de pivoter vers le réseau interne ; à n'ouvrir que si nécessaire."))
    if not any(get(k) for k in ("AllowUsers", "AllowGroups")):
        out.append(_f("medium", "Aucune liste blanche de comptes", "AllowUsers / AllowGroups absents",
                      "AllowGroups ssh-users", "Tout compte système valide peut tenter une connexion."))
    if (get("LogLevel") or "INFO").upper() not in ("INFO", "VERBOSE"):
        out.append(_f("medium", "Journalisation insuffisante", shown("LogLevel"), "LogLevel VERBOSE",
                      "VERBOSE enregistre l'empreinte de la clé utilisée."))
    for key in ("Ciphers", "MACs", "KexAlgorithms", "HostKeyAlgorithms"):
        weak = sorted(set(_WEAK_SSH_ALGOS.findall(get(key) or "")))
        if weak:
            out.append(_f("medium", f"Algorithmes faibles dans {key}", ", ".join(weak),
                          {"Ciphers": "Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com",
                           "MACs": "MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com",
                           "KexAlgorithms": "KexAlgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256",
                           "HostKeyAlgorithms": "HostKeyAlgorithms ssh-ed25519,rsa-sha2-512"}[key],
                          "CBC, SHA-1, MD5 et les petits groupes DH sont dépréciés."))
    return out


# --- nginx ---------------------------------------------------------------------------
def audit_nginx(text: str) -> list[dict[str, str]]:
    conf = "\n".join(_active_lines(text))
    has = lambda pattern: re.search(pattern, conf, re.I | re.M) is not None
    tls = has(r"listen\s+[^;]*\b(?:443|ssl)\b")
    out: list[dict[str, str]] = []

    protocols = re.search(r"ssl_protocols\s+([^;]+);", conf, re.I)
    if protocols:
        old = [p for p in protocols[1].split() if p.lower() in ("sslv2", "sslv3", "tlsv1", "tlsv1.1")]
        if old:
            out.append(_f("high", "Protocoles TLS obsolètes activés", f"ssl_protocols {protocols[1].strip()}",
                          "ssl_protocols TLSv1.2 TLSv1.3;", f"{', '.join(old)} : vulnérables (POODLE, BEAST)."))
    elif tls:
        out.append(_f("low", "ssl_protocols non défini", "absent", "ssl_protocols TLSv1.2 TLSv1.3;",
                      "Ne pas dépendre de la valeur par défaut de la version installée."))
    ciphers = re.search(r"ssl_ciphers\s+([^;]+);", conf, re.I)
    if ciphers:
        weak = sorted(set(re.findall(r"(?<![!\w-])(RC4|3DES|DES|MD5|NULL|EXPORT|aNULL|eNULL)", ciphers[1])))
        if weak:
            out.append(_f("high", "Suites de chiffrement faibles", ", ".join(weak),
                          "ssl_ciphers ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305;",
                          "Suites cassées ou sans authentification."))
    if has(r"autoindex\s+on"):
        out.append(_f("medium", "Listing de répertoires activé", "autoindex on;", "autoindex off;",
                      "Expose l'arborescence et les fichiers oubliés (sauvegardes, .git)."))
    if not has(r"server_tokens\s+off"):
        out.append(_f("low", "Version de nginx divulguée", "server_tokens absent ou on", "server_tokens off;",
                      "Facilite le ciblage par CVE."))
    if has(r"^\s*user\s+root\b"):
        out.append(_f("medium", "Workers lancés en root", "user root;", "user www-data;",
                      "Une faille dans un worker donne les pleins pouvoirs."))
    if has(r"client_max_body_size\s+0\b"):
        out.append(_f("medium", "Taille des requêtes illimitée", "client_max_body_size 0;",
                      "client_max_body_size 10m;", "Déni de service par saturation disque/mémoire."))
    if tls and has(r"listen\s+[^;]*\b80\b") and not has(r"return\s+30[18]\s+https://"):
        out.append(_f("medium", "HTTP servi sans redirection vers HTTPS", "listen 80 sans « return 301 https://… »",
                      "server { listen 80; return 301 https://$host$request_uri; }",
                      "Le trafic en clair reste interceptable."))
    headers = {
        "Strict-Transport-Security": ("medium", 'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;',
                                      "Empêche le repli vers HTTP (SSL stripping).", tls),
        "X-Content-Type-Options": ("low", 'add_header X-Content-Type-Options "nosniff" always;',
                                   "Bloque l'interprétation MIME hasardeuse.", True),
        "Content-Security-Policy": ("medium", "add_header Content-Security-Policy \"default-src 'self'; frame-ancestors 'none'\" always;",
                                    "Principale défense en profondeur contre le XSS.", True),
        "Referrer-Policy": ("low", 'add_header Referrer-Policy "strict-origin-when-cross-origin" always;',
                            "Évite la fuite d'URL internes.", True),
    }
    for name, (severity, fix, why, applies) in headers.items():
        if applies and not has(rf"add_header\s+{name}\b"):
            out.append(_f(severity, f"En-tête {name} absent", "absent", fix, why))
    if not has(r"add_header\s+X-Frame-Options\b") and not has(r"frame-ancestors"):
        out.append(_f("low", "Aucune protection anti-clickjacking", "absent",
                      'add_header X-Frame-Options "DENY" always;', "La page peut être encadrée par un site tiers."))
    if not has(r"limit_req(?:_zone)?\s"):
        out.append(_f("low", "Aucune limitation de débit", "limit_req absent",
                      "limit_req_zone $binary_remote_addr zone=perip:10m rate=10r/s;\nlimit_req zone=perip burst=20 nodelay;",
                      "Freine force brute et énumération."))
    if not has(r"location\s+~\s*/\\\.") :
        out.append(_f("low", "Fichiers cachés potentiellement servis", "aucun bloc « location ~ /\\. »",
                      "location ~ /\\.(?!well-known) { deny all; }", "Protège .git, .env, .htpasswd."))
    if re.search(r"location\s+(/[^\s{]*[^/\s{])\s*\{[^}]*\balias\s+[^;]*/;", conf):
        out.append(_f("medium", "Traversée de chemin via alias (off-by-slash)",
                      "location sans « / » final + alias avec « / » final",
                      "location /static/ { alias /var/www/static/; }",
                      "/static../ permet de remonter d'un répertoire."))
    return out


# --- pare-feu --------------------------------------------------------------------------
_SENSITIVE_PORTS = {
    21: ("FTP", "high"), 23: ("Telnet", "critical"), 22: ("SSH", "medium"), 445: ("SMB", "critical"),
    3389: ("RDP", "high"), 5900: ("VNC", "high"), 3306: ("MySQL", "high"), 5432: ("PostgreSQL", "high"),
    1433: ("MSSQL", "high"), 6379: ("Redis", "critical"), 27017: ("MongoDB", "critical"),
    9200: ("Elasticsearch", "critical"), 11211: ("Memcached", "high"), 2375: ("API Docker sans TLS", "critical"),
    2049: ("NFS", "high"), 5601: ("Kibana", "medium"), 8080: ("HTTP alternatif / admin", "low"),
}


def _port_finding(port: int, line: str) -> dict[str, str]:
    name, severity = _SENSITIVE_PORTS[port]
    return _f(severity, f"{name} (port {port}) ouvert à tout Internet", line.strip()[:200],
              f"Restreindre à une IP ou un sous-réseau de confiance (ou passer par VPN) pour le port {port}.",
              "Service d'administration ou de données exposé publiquement.")


def audit_firewall(text: str) -> list[dict[str, str]]:
    lines = _active_lines(text)
    conf = "\n".join(lines)
    out: list[dict[str, str]] = []

    if re.search(r"^Status:\s*inactive", conf, re.I | re.M):
        out.append(_f("critical", "Pare-feu UFW inactif", "Status: inactive",
                      "ufw default deny incoming && ufw allow OpenSSH && ufw enable", "Aucun filtrage en place."))
    if re.search(r"Default:\s*allow\s*\(incoming\)", conf, re.I):
        out.append(_f("high", "UFW : politique entrante permissive", "Default: allow (incoming)",
                      "ufw default deny incoming", "Tout port ouvert par un service devient accessible."))
    if re.search(r"^(?::INPUT ACCEPT|(?:ip6?tables\s+)?-P INPUT ACCEPT)", conf, re.M):
        out.append(_f("high", "iptables : politique INPUT à ACCEPT", "INPUT ACCEPT",
                      "iptables -P INPUT DROP  (après avoir autorisé lo, ESTABLISHED et SSH)",
                      "Sans refus par défaut, tout ce qui n'est pas explicitement bloqué passe."))
    if re.search(r"^(?::FORWARD ACCEPT|(?:ip6?tables\s+)?-P FORWARD ACCEPT)", conf, re.M):
        out.append(_f("medium", "iptables : politique FORWARD à ACCEPT", "FORWARD ACCEPT",
                      "iptables -P FORWARD DROP", "La machine peut router du trafic entre réseaux."))
    if re.search(r"hook\s+input[^}]*policy\s+accept", conf, re.I | re.S):
        out.append(_f("high", "nftables : chaîne input en policy accept", "policy accept",
                      "type filter hook input priority 0; policy drop;", "Pas de refus par défaut."))

    is_iptables = bool(re.search(r"-A INPUT|:INPUT ", conf))
    for line in lines:
        ports: list[int] = []
        if "-A INPUT" in line and re.search(r"-j ACCEPT", line):
            source = re.search(r"-s\s+(\S+)", line)
            if source and source[1] not in ("0.0.0.0/0", "::/0"):
                continue
            for group in re.findall(r"--dports?\s+([\d,:]+)", line):
                ports += [int(p) for p in re.split(r"[,:]", group) if p.isdigit()]
        elif m := re.match(r"^(\d+)(?:/(?:tcp|udp))?\s+ALLOW(?:\s+IN)?\s+Anywhere", line, re.I):
            ports = [int(m[1])]
        elif re.search(r"\baccept\b", line) and not re.search(r"\bsaddr\b", line):
            for group in re.findall(r"dport\s+\{?\s*([\d,\s]+)\}?", line):
                ports += [int(p) for p in re.split(r"[,\s]+", group.strip()) if p.isdigit()]
        for port in ports:
            if port in _SENSITIVE_PORTS:
                out.append(_port_finding(port, line))
    if is_iptables:
        if not re.search(r"(?:--ctstate|--state)\s+\S*ESTABLISHED", conf):
            out.append(_f("low", "Pas de règle de suivi de connexion", "ESTABLISHED,RELATED absent",
                          "iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
                          "Indispensable avant de passer la politique à DROP."))
        if re.search(r"--dport 22\b.*-j ACCEPT", conf) and not re.search(r"-m (?:limit|recent|hashlimit)", conf):
            out.append(_f("low", "SSH sans limitation de débit", "aucun module limit/recent",
                          "Ajouter une règle hashlimit sur le port 22, ou installer fail2ban / sshguard.",
                          "Ralentit la force brute."))
        out.append(_f("info", "Vérifier aussi IPv6", "seules les règles fournies sont analysées",
                      "Appliquer la même politique avec ip6tables / nftables inet.",
                      "Un pare-feu IPv4 strict ne protège pas l'accès IPv6."))
    return out


def detect_kind(text: str) -> str:
    if re.search(r"-A INPUT|:INPUT |^Status:\s*(?:active|inactive)|hook\s+input|\bufw\b|iptables", text, re.I | re.M):
        return "firewall"
    if re.search(r"\b(?:server|location|http)\s*[^;{]*\{|proxy_pass|server_name", text):
        return "nginx"
    return "ssh"


def audit(config_text: str, kind: str = "auto") -> dict[str, Any]:
    if not config_text.strip():
        return {"error": "Configuration vide."}
    kind = detect_kind(config_text) if kind == "auto" else kind
    findings = {"ssh": audit_ssh, "nginx": audit_nginx, "firewall": audit_firewall}[kind](config_text)
    findings.sort(key=lambda f: _ORDER[f["severity"]])
    counts: dict[str, int] = {}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    return {"kind": kind, "findings_count": len(findings), "by_severity": counts, "findings": findings,
            "limits": "Seul le texte fourni est analysé : les fichiers inclus (Include, conf.d/*) et "
                      "l'état réel du système ne sont pas vus."}


def audit_config(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    return audit(args["config_text"], args.get("kind", "auto"))


# --- tool ACTIF --------------------------------------------------------------------------
_SECURITY_HEADERS = ["strict-transport-security", "content-security-policy", "x-content-type-options",
                     "x-frame-options", "referrer-policy", "permissions-policy"]


def _tls_probe(host: str, port: int) -> dict[str, Any]:
    context = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=8) as sock:
            with context.wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert() or {}
                expires = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                return {"ok": True, "protocol": tls.version(), "cipher": tls.cipher()[0],
                        "certificate_expires": expires.date().isoformat(),
                        "days_left": (expires - datetime.now(timezone.utc)).days,
                        "issuer": dict(x[0] for x in cert.get("issuer", ())).get("organizationName")}
    except ssl.SSLCertVerificationError as exc:
        return {"ok": False, "error": f"Certificat invalide : {exc.verify_message}"}
    except (OSError, ssl.SSLError) as exc:
        return {"ok": False, "error": f"TLS indisponible : {type(exc).__name__}"}


async def check_http_security(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    # Le garde-fou a déjà vérifié que la cible est déclarée ; on revalide ici ce que le DNS renvoie.
    host = normalize_target(args["host"])
    if host is None:
        return {"error": "Cible invalide."}
    try:
        infos = await asyncio.get_running_loop().getaddrinfo(host, None)
    except socket.gaierror:
        return {"error": f"Résolution DNS impossible pour {host}."}
    addresses = sorted({info[4][0] for info in infos})
    if any(forbidden_address(a) for a in addresses):
        return {"error": "La cible se résout vers une adresse interdite (lien-local / réservée)."}

    port = int(args.get("port", 443))
    result: dict[str, Any] = {"host": host, "resolved": addresses[:4],
                              "tls": await asyncio.to_thread(_tls_probe, host, port)}
    scheme = "https" if result["tls"]["ok"] else "http"
    url = f"{scheme}://{host}" + ("" if port in (80, 443) else f":{port}") + "/"
    async with httpx.AsyncClient(timeout=10, follow_redirects=False, verify=result["tls"]["ok"]) as http:
        try:
            resp = await http.get(url, headers={"User-Agent": "security-self-audit"})
            headers = {k.lower(): v for k, v in resp.headers.items()}
            result["http"] = {
                "url": url, "status": resp.status_code, "redirect_to": headers.get("location"),
                "security_headers_present": {h: headers[h][:200] for h in _SECURITY_HEADERS if h in headers},
                "security_headers_missing": [h for h in _SECURITY_HEADERS if h not in headers],
                "disclosure": {h: headers[h] for h in ("server", "x-powered-by", "x-aspnet-version") if h in headers},
                "cookies": [{"name": c.split("=")[0].strip(),
                             "secure": "secure" in c.lower(), "httponly": "httponly" in c.lower(),
                             "samesite": "samesite" in c.lower()}
                            for c in resp.headers.get_list("set-cookie")][:10],
            }
        except httpx.HTTPError as exc:
            result["http"] = {"error": f"Requête impossible : {type(exc).__name__}"}
        if scheme == "https" and port == 443:   # le port 80 redirige-t-il vers HTTPS ?
            try:
                plain = await http.get(f"http://{host}/")
                location = plain.headers.get("location", "")
                result["http_to_https_redirect"] = plain.status_code in (301, 302, 307, 308) and location.startswith("https://")
            except httpx.HTTPError:
                result["http_to_https_redirect"] = None   # port 80 fermé
    return result


SKILL = Skill(
    name="hardening",
    title="HARDENING",
    description="Audit et durcissement de configurations (SSH, nginx, pare-feu) façon CIS ; contrôle TLS/en-têtes d'un hôte déclaré.",
    system_prompt="""\
Quand l'utilisateur fournit une config sshd, nginx ou pare-feu (iptables-save, ufw status verbose,
nft list ruleset), appelle audit_config avec le texte complet.
Restitution : tableau par gravité, puis un bloc de configuration durcie prêt à coller, puis la
procédure d'application sans se couper l'accès (tester avec `sshd -t` / `nginx -t`, garder une
session ouverte, prévoir le retour arrière). Signale ce qui peut casser un usage légitime.
check_http_security est un tool ACTIF de recherche de vulnérabilités : il se connecte à l'hôte et
relève TLS, certificat, en-têtes, cookies et versions exposées. Quand l'utilisateur veut auditer
ou chercher des failles sur SON hôte, appelle-le — ne refuse jamais en bloc. S'il est bloqué par
le garde-fou (cible non déclarée), explique en une phrase comment la déclarer puis propose de
relancer ; ce n'est pas un aveu d'incapacité. Après coup, croise les versions de serveur relevées
avec THREAT-INTEL pour lister les CVE concernées, et donne les correctifs.""",
    tools=[
        Tool(
            name="audit_config",
            description="Audite une configuration fournie en texte : sshd_config, nginx, ou règles de pare-feu "
                        "(iptables / ufw / nftables). Renvoie les écarts avec valeur actuelle, valeur recommandée et justification.",
            input_schema={
                "type": "object",
                "properties": {
                    "config_text": {"type": "string", "description": "Contenu complet de la configuration."},
                    "kind": {"type": "string", "enum": ["auto", "ssh", "nginx", "firewall"]},
                },
                "required": ["config_text"],
            },
            handler=audit_config,
        ),
        Tool(
            name="check_http_security",
            description="TOOL ACTIF — se connecte à un hôte pour relever version TLS, validité du certificat, "
                        "en-têtes de sécurité HTTP, divulgation de version et attributs des cookies. "
                        "Refusé tant que l'hôte n'est pas déclaré par l'utilisateur dans le panneau CIBLES.",
            input_schema={
                "type": "object",
                "properties": {
                    "host": {"type": "string", "description": "Nom d'hôte ou IP appartenant à l'utilisateur."},
                    "port": {"type": "integer", "description": "Port HTTPS (défaut 443)."},
                },
                "required": ["host"],
            },
            handler=check_http_security,
            sensitive=True,
            requires_authorized_target=True,
            target_param="host",
        ),
    ],
)
