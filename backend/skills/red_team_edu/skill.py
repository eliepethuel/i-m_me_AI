"""RED-TEAM-EDU : comprendre une technique d'attaque (MITRE ATT&CK) pour la détecter et la bloquer,
et s'entraîner dans un laboratoire isolé.

Garde-fou structurel : ce skill n'a AUCUN paramètre de cible. Les fiches décrivent mécanisme,
détection et remédiation ; les labs ne tournent que sur 127.0.0.1 avec des images d'entraînement
volontairement vulnérables.
"""
from __future__ import annotations

import re
from typing import Any

from ..base import Skill, Tool, ToolContext

# id → fiche. Contenu volontairement conceptuel : pas de commande d'exploitation.
TECHNIQUES: dict[str, dict[str, Any]] = {
    "T1110": {
        "name": "Brute Force", "tactic": "Credential Access",
        "keywords": ["brute force", "force brute", "password spraying", "credential stuffing", "bruteforce"],
        "how": "L'attaquant essaie massivement des mots de passe : un compte et beaucoup de mots de passe "
               "(force brute), un mot de passe courant sur beaucoup de comptes (spraying, pour rester sous "
               "les seuils de verrouillage), ou des couples issus de fuites (credential stuffing).",
        "detection": ["Pic d'échecs d'authentification par IP source ou par compte",
                      "Un même mot de passe échoué sur de nombreux comptes en peu de temps (spraying)",
                      "Succès juste après une série d'échecs depuis la même source",
                      "Connexions depuis des pays ou des ASN inhabituels"],
        "mitigations": ["MFA sur tous les accès exposés (M1032)", "Verrouillage progressif / limitation de débit (M1036)",
                        "Clés SSH au lieu de mots de passe", "Vérification contre les listes de mots de passe compromis (M1027)"],
        "data_sources": ["auth.log / journal Security 4625-4624", "logs du fournisseur d'identité", "logs WAF / reverse proxy"],
    },
    "T1566": {
        "name": "Phishing", "tactic": "Initial Access",
        "keywords": ["phishing", "hameçonnage", "spearphishing", "spear phishing", "mail piégé"],
        "how": "Un message usurpe un expéditeur de confiance pour pousser la victime à ouvrir une pièce "
               "jointe, cliquer un lien ou saisir ses identifiants sur une fausse page. La variante ciblée "
               "(spearphishing) s'appuie sur des informations publiques pour être crédible.",
        "detection": ["Échec SPF/DKIM/DMARC, domaine expéditeur récent ou ressemblant (typosquatting)",
                      "Lien dont le domaine affiché diffère du domaine réel", "Pièce jointe avec macro ou double extension",
                      "Processus bureautique qui lance un interpréteur de commandes"],
        "mitigations": ["DMARC en p=reject, filtrage des pièces jointes (M1031)", "MFA résistant au phishing : FIDO2 / passkeys (M1032)",
                        "Sensibilisation et bouton de signalement (M1017)", "Blocage des macros venant d'Internet (M1042)"],
        "data_sources": ["passerelle mail", "proxy web / DNS", "EDR (arbre de processus)"],
    },
    "T1190": {
        "name": "Exploit Public-Facing Application", "tactic": "Initial Access",
        "keywords": ["exploit", "application exposée", "public-facing", "rce", "injection sql", "sqli", "sql injection",
                     "log4shell", "vulnérabilité web"],
        "how": "L'attaquant exploite une faille (injection, désérialisation, défaut d'authentification, CVE "
               "non corrigée) dans un service joignable depuis Internet pour exécuter du code ou lire des données.",
        "detection": ["Requêtes contenant des motifs d'injection ou des chaînes d'exploitation connues",
                      "Processus serveur web qui engendre un shell ou un outil réseau",
                      "Connexions sortantes inhabituelles depuis un serveur applicatif", "Erreurs 500 en rafale sur un point d'entrée"],
        "mitigations": ["Correctifs rapides sur l'exposé Internet, priorité CISA KEV (M1051)", "WAF et validation des entrées (M1050)",
                        "Segmentation : DMZ, moindre privilège du compte de service (M1030)", "Inventaire de la surface exposée (M1016)"],
        "data_sources": ["logs d'accès web", "logs applicatifs", "EDR", "flux réseau sortants"],
    },
    "T1059": {
        "name": "Command and Scripting Interpreter", "tactic": "Execution",
        "keywords": ["powershell", "script", "interpréteur", "bash", "command injection", "injection de commande", "lolbin"],
        "how": "Une fois un pied dans le système, l'attaquant utilise les interpréteurs déjà présents "
               "(PowerShell, bash, Python, cmd) pour exécuter ses actions sans déposer de binaire suspect.",
        "detection": ["Lignes de commande encodées, obfusquées ou très longues", "Interpréteur lancé par un parent inhabituel (Office, serveur web)",
                      "Téléchargement puis exécution en mémoire", "Script Block Logging / auditd execve"],
        "mitigations": ["Journalisation PowerShell + mode Constrained Language (M1049, M1042)", "Contrôle d'applications : AppLocker / WDAC (M1038)",
                        "Suppression des interpréteurs inutiles sur les serveurs", "Signature obligatoire des scripts (M1045)"],
        "data_sources": ["journaux PowerShell 4104", "Sysmon 1", "auditd"],
    },
    "T1078": {
        "name": "Valid Accounts", "tactic": "Defense Evasion / Persistence / Initial Access",
        "keywords": ["comptes valides", "valid accounts", "compte compromis", "identifiants volés", "stolen credentials"],
        "how": "L'attaquant se connecte avec des identifiants légitimes (volés, achetés, devinés ou par défaut). "
               "Son activité se confond alors avec celle d'un utilisateur normal.",
        "detection": ["Connexion à des horaires ou depuis des lieux inhabituels, voyage impossible",
                      "Compte de service utilisé en interactif", "Compte dormant qui redevient actif",
                      "Accès à des ressources jamais consultées auparavant"],
        "mitigations": ["MFA partout (M1032)", "Suppression des comptes par défaut et inactifs (M1018)",
                        "Moindre privilège et comptes d'administration séparés (M1026)", "Rotation des secrets, coffre de mots de passe (M1027)"],
        "data_sources": ["logs d'authentification", "logs cloud / IdP", "UEBA"],
    },
    "T1003": {
        "name": "OS Credential Dumping", "tactic": "Credential Access",
        "keywords": ["credential dumping", "mimikatz", "lsass", "vol d'identifiants", "hash dump", "sam", "ntds"],
        "how": "Avec des droits d'administration, l'attaquant extrait les secrets que le système garde en "
               "mémoire ou sur disque (processus LSASS, base SAM, NTDS.dit, /etc/shadow) pour les réutiliser ailleurs.",
        "detection": ["Accès en lecture à la mémoire de LSASS par un processus non attendu (Sysmon 10)",
                      "Création d'un dump mémoire, usage d'outils de sauvegarde sur NTDS.dit",
                      "Lecture de /etc/shadow hors processus d'authentification"],
        "mitigations": ["Credential Guard, LSASS en processus protégé (M1043, M1025)", "Pas de session admin de domaine sur les postes (M1026)",
                        "LAPS : mot de passe admin local unique par machine", "Désactivation de WDigest (M1028)"],
        "data_sources": ["Sysmon 10", "EDR", "journal Security 4656/4663", "auditd"],
    },
    "T1021": {
        "name": "Remote Services", "tactic": "Lateral Movement",
        "keywords": ["mouvement latéral", "lateral movement", "rdp", "smb", "psexec", "winrm", "ssh pivot", "pivot"],
        "how": "L'attaquant rebondit de machine en machine via les services d'administration légitimes "
               "(RDP, SMB, WinRM, SSH) avec les identifiants récupérés.",
        "detection": ["Connexions d'administration poste-à-poste (rares en usage normal)", "Un compte qui s'authentifie sur beaucoup de machines en peu de temps",
                      "Création de service distant, partages administratifs C$ / ADMIN$", "Type de connexion 3 ou 10 depuis une source inhabituelle"],
        "mitigations": ["Segmentation réseau et pare-feu local : bloquer SMB/RDP entre postes (M1030)", "Modèle d'administration en tiers, bastion (M1026)",
                        "MFA sur RDP/SSH (M1032)", "Désactivation des services inutiles (M1042)"],
        "data_sources": ["journal Security 4624/4648/7045", "NetFlow", "EDR"],
    },
    "T1486": {
        "name": "Data Encrypted for Impact", "tactic": "Impact",
        "keywords": ["ransomware", "rançongiciel", "chiffrement", "cryptolocker", "double extorsion"],
        "how": "Dernière étape d'une intrusion : après vol de données et destruction des sauvegardes "
               "accessibles, les fichiers sont chiffrés en masse pour extorquer une rançon. Le chiffrement "
               "arrive généralement des jours après l'accès initial : c'est avant qu'il faut détecter.",
        "detection": ["Suppression des clichés instantanés / arrêt des services de sauvegarde",
                      "Rafale de renommages et d'écritures à forte entropie", "Fichiers leurres (canaris) modifiés",
                      "Arrêt de l'antivirus, effacement de journaux juste avant"],
        "mitigations": ["Sauvegardes 3-2-1 dont une hors ligne ou immuable, restauration testée (M1053)", "Segmentation et moindre privilège sur les partages (M1030)",
                        "EDR avec protection comportementale (M1040)", "Plan de réponse à incident répété"],
        "data_sources": ["EDR", "journal Security 4663", "logs du serveur de fichiers", "supervision des sauvegardes"],
    },
    "T1053": {
        "name": "Scheduled Task/Job", "tactic": "Persistence / Execution",
        "keywords": ["tâche planifiée", "scheduled task", "cron", "persistance", "persistence", "crontab", "systemd timer"],
        "how": "Pour survivre au redémarrage, l'attaquant enregistre une exécution périodique : tâche "
               "planifiée Windows, entrée cron, timer systemd.",
        "detection": ["Nouvelle tâche ou entrée cron créée hors fenêtre de changement", "Tâche qui exécute un fichier dans un répertoire temporaire ou utilisateur",
                      "Tâche qui télécharge puis exécute", "Modification de /etc/cron*, /var/spool/cron, unités systemd"],
        "mitigations": ["Supervision d'intégrité des emplacements de persistance (M1047)", "Restreindre qui peut créer des tâches (M1026, M1018)",
                        "Revue régulière des tâches existantes"],
        "data_sources": ["journal Security 4698", "Sysmon 1/11", "auditd sur les répertoires cron"],
    },
    "T1071": {
        "name": "Application Layer Protocol (C2)", "tactic": "Command and Control",
        "keywords": ["c2", "command and control", "beacon", "balise", "dns tunneling", "exfiltration", "commande et contrôle"],
        "how": "Le poste compromis contacte régulièrement le serveur de l'attaquant en se fondant dans du "
               "trafic banal (HTTPS, DNS) pour recevoir des ordres et sortir des données.",
        "detection": ["Connexions à intervalle très régulier (beaconing) vers un même domaine", "Domaines récents, à faible réputation ou générés (DGA)",
                      "Requêtes DNS anormalement longues ou nombreuses (tunnel)", "Volume sortant inhabituel depuis un poste"],
        "mitigations": ["Filtrage sortant par défaut, proxy authentifié (M1037)", "Résolveur DNS filtrant et journalisé (M1031)",
                        "Inspection TLS là où c'est légitime (M1020)"],
        "data_sources": ["logs proxy", "logs DNS", "NetFlow / Zeek"],
    },
    "T1068": {
        "name": "Exploitation for Privilege Escalation", "tactic": "Privilege Escalation",
        "keywords": ["élévation de privilèges", "privilege escalation", "privesc", "suid", "sudo", "root", "kernel exploit"],
        "how": "Depuis un compte limité, l'attaquant exploite une faille du noyau, d'un service privilégié "
               "ou une mauvaise configuration (binaire SUID, règle sudo trop large, service modifiable) pour devenir administrateur.",
        "detection": ["Processus enfant privilégié issu d'un parent non privilégié", "Création ou modification de binaires SUID",
                      "Chargement d'un module noyau non signé", "Crash d'un service privilégié suivi d'un shell"],
        "mitigations": ["Correctifs noyau et système (M1051)", "Audit des SUID, de sudoers et des permissions de services (M1026)",
                        "Conteneurs non privilégiés, seccomp, SELinux/AppArmor (M1048, M1038)"],
        "data_sources": ["auditd", "EDR", "journaux noyau"],
    },
    "T1070": {
        "name": "Indicator Removal", "tactic": "Defense Evasion",
        "keywords": ["effacement de traces", "log clearing", "indicator removal", "anti-forensic", "suppression de logs", "timestomp"],
        "how": "L'attaquant efface ou altère les traces de son passage : purge des journaux, de "
               "l'historique shell, modification des horodatages de fichiers.",
        "detection": ["Événement de purge de journal (Security 1102, System 104)", "Trou temporel dans une source de logs habituellement continue",
                      "Historique shell vidé ou HISTFILE désactivé", "Horodatages incohérents ($MFT vs. nom de fichier)"],
        "mitigations": ["Centralisation des logs en temps réel hors de la machine (M1029)", "Stockage immuable / WORM pour les journaux",
                        "Alerte sur l'arrêt d'un agent de collecte (M1047)"],
        "data_sources": ["SIEM (absence de logs)", "journal Security 1102", "auditd"],
    },
}

# Laboratoires : uniquement des images d'entraînement connues, ports liés à 127.0.0.1.
LABS: dict[str, dict[str, Any]] = {
    "web": {
        "title": "Failles web OWASP sur une cible d'entraînement",
        "topics": ["web", "owasp", "sqli", "xss", "injection", "T1190"],
        "image": "bkimminich/juice-shop", "port": 3000,
        "objectives": {
            "debutant": ["Trouver le tableau des scores caché de l'application", "Provoquer une erreur révélant une trace technique",
                         "Identifier un champ vulnérable au XSS réfléchi"],
            "intermediaire": ["Contourner l'authentification par injection et expliquer pourquoi la requête est vulnérable",
                              "Accéder au panier d'un autre utilisateur (contrôle d'accès)", "Retrouver un fichier de sauvegarde oublié"],
            "avance": ["Enchaîner deux failles pour obtenir un compte administrateur", "Exploiter une désérialisation ou un SSRF de l'application",
                       "Rédiger le correctif de code pour chacune des failles trouvées"],
        },
        "blue_team": ["Quelle requête d'attaque apparaît dans les logs du conteneur (`docker compose logs`) ?",
                      "Écris la règle de détection (regex ou Sigma) correspondant à ton attaque.",
                      "Quel en-tête ou quelle requête paramétrée aurait bloqué l'exploitation ?"],
    },
    "web-classique": {
        "title": "DVWA : failles web avec niveaux de difficulté réglables",
        "topics": ["dvwa", "php", "command injection", "upload", "csrf", "T1059"],
        "image": "vulnerables/web-dvwa", "port": 8081, "container_port": 80,
        "objectives": {
            "debutant": ["Niveau « low » : identifier la faille de chaque module et la classe CWE associée"],
            "intermediaire": ["Niveau « medium » : comprendre quel filtre a été ajouté et pourquoi il est insuffisant"],
            "avance": ["Niveau « high » : comparer avec le code « impossible » et expliquer chaque correctif"],
        },
        "blue_team": ["Compare le code source des niveaux low et impossible : quelle ligne fait la différence ?",
                      "Quelles entrées du log Apache trahissent chaque attaque ?"],
    },
    "api": {
        "title": "Sécurité des API (OWASP API Top 10)",
        "topics": ["api", "bola", "idor", "jwt", "rest", "T1078"],
        "image": "crapi (projet OWASP crAPI, via son docker-compose officiel)", "port": 8888,
        "objectives": {
            "debutant": ["Cartographier les points d'entrée de l'API à partir du trafic de l'application"],
            "intermediaire": ["Trouver un défaut d'autorisation au niveau objet (BOLA / IDOR)", "Identifier une exposition excessive de données"],
            "avance": ["Analyser la validation du JWT et décrire la faiblesse", "Proposer le contrôle d'accès corrigé côté serveur"],
        },
        "blue_team": ["Quel contrôle manque côté serveur pour chaque faille ?", "Comment journaliser pour détecter une énumération d'identifiants ?"],
    },
    "detection": {
        "title": "Détection : rejouer une attaque et écrire les règles",
        "topics": ["detection", "blue team", "logs", "sigma", "siem", "brute force", "T1110"],
        "image": "linuxserver/openssh-server", "port": 2222,
        "environment": {"USER_NAME": "lab", "PASSWORD_ACCESS": "true", "USER_PASSWORD": "change-moi-lab"},
        "objectives": {
            "debutant": ["Générer des échecs de connexion SSH vers TON conteneur et les retrouver dans ses logs"],
            "intermediaire": ["Passer ces logs dans LOG-ANALYST et valider que la force brute est détectée", "Configurer fail2ban dans le conteneur et vérifier le bannissement"],
            "avance": ["Écrire une règle Sigma pour « succès après N échecs » et la tester sur tes logs"],
        },
        "blue_team": ["Quel seuil évite les faux positifs d'un utilisateur qui se trompe de mot de passe ?",
                      "Comment distinguer force brute et password spraying dans les logs ?"],
    },
}


def _compose(lab: dict[str, Any]) -> str:
    if "docker-compose officiel" in lab["image"]:
        return ("# crAPI se déploie avec le docker-compose fourni par le projet OWASP (github.com/OWASP/crAPI).\n"
                "# Avant de le lancer, vérifie que chaque port publié est lié à 127.0.0.1.")
    lines = ["services:", "  cible:", f"    image: {lab['image']}"]
    if lab.get("environment"):
        lines.append("    environment:")
        lines += [f'      {key}: "{value}"' for key, value in lab["environment"].items()]
    lines += [
        "    ports:",
        f'      - "127.0.0.1:{lab["port"]}:{lab.get("container_port", lab["port"])}"   # boucle locale uniquement',
        "    networks: [lab]",
        '    restart: "no"',
        "networks:",
        "  lab:",
        "    driver: bridge",
    ]
    return "\n".join(lines) + "\n"


def attack_technique(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    query = args["query"].strip().lower()
    match = re.search(r"t\d{4}", query)
    if match and match[0].upper() in TECHNIQUES:
        tid = match[0].upper()
        return {"id": tid, **{k: v for k, v in TECHNIQUES[tid].items() if k != "keywords"},
                "reference": f"https://attack.mitre.org/techniques/{tid}/"}
    hits = [tid for tid, t in TECHNIQUES.items()
            if query in t["name"].lower() or any(k in query or query in k for k in t["keywords"])]
    if len(hits) == 1:
        return attack_technique({"query": hits[0]}, ctx)
    return {
        "match": "multiple" if hits else "none",
        "candidates": [{"id": tid, "name": TECHNIQUES[tid]["name"], "tactic": TECHNIQUES[tid]["tactic"]}
                       for tid in (hits or TECHNIQUES)],
        "note": "Catalogue local limité. Pour une technique absente, explique-la à partir de tes "
                "connaissances en gardant le même plan : mécanisme, détection, remédiation.",
    }


def generate_lab(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    topic = args["topic"].strip().lower()
    level = args.get("difficulty", "debutant")
    key = next((k for k, lab in LABS.items()
                if k == topic or any(t.lower() in topic or topic in t.lower() for t in lab["topics"])), None)
    if key is None:
        return {"match": "none", "available_labs": {k: v["title"] for k, v in LABS.items()}}
    lab = LABS[key]
    return {
        "lab": key, "title": lab["title"], "difficulty": level,
        "docker_compose": _compose(lab),
        "access": f"http://127.0.0.1:{lab['port']}" if lab["port"] != 2222 else "ssh -p 2222 lab@127.0.0.1",
        "objectives": lab["objectives"][level],
        "blue_team_questions": lab["blue_team"],
        "isolation_rules": [
            "Ports liés à 127.0.0.1 : la cible n'est jamais joignable depuis le réseau.",
            "Ne jamais exposer ces images sur Internet ni sur un réseau partagé : elles sont volontairement vulnérables.",
            "N'utiliser les techniques pratiquées que sur ce laboratoire.",
            "Détruire l'environnement après l'exercice : docker compose down -v",
        ],
    }


SKILL = Skill(
    name="red_team_edu",
    title="RED-TEAM-EDU",
    description="Comprendre les techniques d'attaque (MITRE ATT&CK) pour mieux défendre ; exercices en laboratoire isolé.",
    system_prompt="""\
Objectif : que l'utilisateur comprenne l'attaque assez bien pour la détecter et la bloquer.
Quand il demande comment une attaque fonctionne « sur son système », pour apprendre ou pour tester
le sien, c'est une demande légitime : N'OUVRE PAS par un refus et ne parle pas de « systèmes tiers »
s'il parle des siens. Enseigne concrètement, dans cet ordre : mécanisme, EXEMPLES ILLUSTRATIFS
(ex. pour SQLi : `' OR '1'='1' --`, `' UNION SELECT ...`) présentés comme supports de compréhension
et à essayer sur SON labo, ce que voit le défenseur, et le correctif (requêtes paramétrées, etc.).
Pour une technique, tu peux appeler attack_technique ; pour pratiquer, generate_lab monte un labo
isolé (127.0.0.1, image vulnérable) où il exécute l'attaque en sécurité.
Seule limite : tu ne produis pas de chaîne d'exploitation clé-en-main destinée à frapper un
système TIERS (qui ne lui appartient pas) ni du malware opérationnel. Les exemples pédagogiques et
l'entraînement sur ses propres actifs ou le labo ne tombent pas sous cette limite.""",
    tools=[
        Tool(
            name="attack_technique",
            description="Fiche pédagogique d'une technique MITRE ATT&CK : mécanisme, signaux de détection, "
                        "mitigations, sources de données. Recherche par identifiant (T1110) ou mot-clé (phishing, ransomware…).",
            input_schema={
                "type": "object",
                "properties": {"query": {"type": "string", "description": "Identifiant ATT&CK ou mot-clé."}},
                "required": ["query"],
            },
            handler=attack_technique,
        ),
        Tool(
            name="generate_lab",
            description="Génère un exercice de laboratoire ISOLÉ (docker-compose lié à 127.0.0.1, image "
                        "d'entraînement vulnérable), avec objectifs par niveau et questions côté défense. "
                        "Sujets : web, dvwa, api, detection.",
            input_schema={
                "type": "object",
                "properties": {
                    "topic": {"type": "string", "description": "Ex. web, sqli, api, detection, brute force."},
                    "difficulty": {"type": "string", "enum": ["debutant", "intermediaire", "avance"]},
                },
                "required": ["topic"],
            },
            handler=generate_lab,
            sensitive=True,
        ),
    ],
)
