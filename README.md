# i'm_me_AI

Agent de cyberdéfense outillé, accessible par une interface web de type terminal.
Il aide son propriétaire à comprendre les menaces, auditer **ses propres** systèmes, apprendre
l'offensif pour mieux défendre et répondre aux incidents. Ce n'est pas un outil d'attaque.

```
 Navigateur (terminal néon)
   │  POST /api/chat ──► flux SSE (texte + événements tools en direct)
   ▼
 FastAPI ── auth (identifiant + mot de passe + clé maître → cookie de session)
   │
   ▼
 Boucle d'agent ──► API Anthropic (tool-calling, streaming)
   │
   ▼
 GARDE-FOUS (code Python) ──► journal d'audit (SQLite)
   │
   ▼
 Registre de skills (chargement dynamique de backend/skills/*)
```

## Installation

Prérequis : Python 3.12 et une clé API Anthropic.

```bash
git clone https://github.com/eliepethuel/i-m_me_AI.git
cd i-m_me_AI
python -m venv .venv
.venv/Scripts/activate          # Linux/macOS : source .venv/bin/activate
pip install -r requirements.txt
```

## Configuration

```bash
python -m backend.setup
```

L'assistant crée `.env` à partir de `.env.example`, demande l'identifiant, le mot de passe et la
clé maître (saisie masquée ; une valeur courte est acceptée après avertissement) et n'écrit que leurs **hachages scrypt**. Ouvre ensuite `.env` et
renseigne ta clé API :

```
ANTHROPIC_API_KEY=sk-ant-...
```

`.env` est ignoré par git : aucun secret n'est commité.

**Alternative sans clé dans un fichier** : installe le CLI Anthropic (`ant`, depuis
github.com/anthropics/anthropic-cli/releases) et lance `ant auth login`. Le navigateur s'ouvre,
tu te connectes, et un profil est enregistré sur la machine. Laisse alors `ANTHROPIC_API_KEY`
vide : l'agent utilise ce profil automatiquement. `ant auth status` montre l'identifiant actif.

### Utiliser un autre fournisseur (offre gratuite ou modèle local)

L'API Anthropic est payante à l'usage. L'agent accepte aussi tout service exposant
`/chat/completions` au format OpenAI. Dans `.env` :

```
IMME_PROVIDER=openai_compat
IMME_OPENAI_BASE_URL=https://generativelanguage.googleapis.com/v1beta/openai
IMME_OPENAI_API_KEY=<clé du fournisseur>
IMME_MODEL=<nom d'un modèle du fournisseur, avec appel de fonctions>
```

| Fournisseur | Adresse | Remarque |
|---|---|---|
| Google Gemini | `https://generativelanguage.googleapis.com/v1beta/openai` | Offre gratuite avec clé créée dans Google AI Studio |
| OpenRouter | `https://openrouter.ai/api/v1` | Propose des modèles gratuits (suffixe `:free`) |
| Groq | `https://api.groq.com/openai/v1` | Quota gratuit en tokens par minute souvent trop bas pour l'agent |
| Ollama (local) | `http://localhost:11434/v1` | Aucun compte ni clé ; lent sans carte graphique |

Les offres gratuites et les noms de modèles changent souvent : vérifie-les dans la console du
fournisseur. Chaque requête envoie environ 4 000 tokens (prompt système + définitions des tools)
avant même ton message, ce qui compte dans les quotas par minute.

À savoir : les garde-fous codés (filtre d'entrée, cible déclarée pour les tools actifs, audit) sont
identiques quel que soit le fournisseur. En revanche la politique du prompt est mieux respectée
par un modèle robuste, et la qualité d'analyse dépend du modèle choisi. Sur une offre gratuite,
tes conversations peuvent servir à l'entraînement du fournisseur : n'y colle pas de secrets.

| Variable | Rôle | Défaut |
|---|---|---|
| `ANTHROPIC_API_KEY` | Clé API Anthropic | — |
| `IMME_MODEL` | Modèle utilisé | `claude-opus-5-5` |
| `IMME_EFFORT` | Profondeur de raisonnement (`low` à `max`) | `high` |
| `IMME_ENABLE_FALLBACKS` | Bascule vers un autre modèle si une requête est déclinée par les filtres de sécurité (fonction bêta de l'API) | `true` |
| `IMME_MAX_TOOL_ITERATIONS` | Étapes tool max par tour (autonomie ; plancher anti-boucle) | `20` |
| `IMME_MEMORY_CONTEXT` | Souvenirs récents réinjectés dans le prompt à chaque session | `24` |
| `IMME_WEB_TIMEOUT` | Délai (s) d'une lecture `web_fetch` | `15` |
| `IMME_WEB_MAX_BYTES` | Taille max (octets) d'une page lue | `2000000` |
| `IMME_SEARCH_PROVIDER` | Moteur de recherche web : `duckduckgo` (sans clé) ou `searxng` | `duckduckgo` |
| `IMME_SEARCH_URL` | URL d'instance SearXNG (ou moteur HTML alternatif) | — |
| `IMME_SEARCH_MAX_RESULTS` | Nombre de résultats renvoyés par recherche | `8` |
| `IMME_TOR_PROXY` | Proxy SOCKS d'un démon Tor pour l'accès `.onion` (ex. `socks5h://127.0.0.1:9050`) | — |
| `IMME_COOKIE_SECURE` | Cookie réservé à HTTPS — mettre `true` derrière un reverse proxy TLS | `false` |
| `IMME_DB_PATH` | Fichier SQLite | `data/imme.db` |
| `NVD_API_KEY` | Clé NVD optionnelle (quota plus élevé) | — |

Si l'API répond par une erreur 400 dès le premier message, passe `IMME_ENABLE_FALLBACKS=false`.

## Lancement

```bash
uvicorn backend.main:app --port 8000
```

Puis ouvre http://localhost:8000. L'application écoute sur `127.0.0.1` par défaut : pour l'exposer,
place-la derrière un reverse proxy HTTPS et active `IMME_COOKIE_SECURE=true`.

## Tests

```bash
pytest
```

La suite n'appelle ni l'API Anthropic ni le réseau : la boucle d'agent est testée avec un client simulé.

## Skills

| # | Skill | État | Tools |
|---|---|---|---|
| 1 | THREAT-INTEL | fonctionnel | `cve_lookup`, `cve_search` (base NVD) |
| 2 | LOG-ANALYST | fonctionnel | `analyze_logs` (auth/sshd, nginx/apache, syslog) |
| 3 | CODE-AUDIT | fonctionnel | `scan_code` (20 règles SAST), `check_dependencies` (OSV.dev) |
| 4 | HARDENING | fonctionnel | `audit_config` (sshd, nginx, pare-feu), `check_http_security` (**actif**) |
| 5 | RED-TEAM-EDU | fonctionnel | `attack_technique` (fiches ATT&CK), `generate_lab` (labs isolés) |
| 6 | INCIDENT-RESPONSE | fonctionnel | `ir_playbook` |
| 7 | SOC-ENG-AWARENESS | fonctionnel | `phishing_red_flags` |
| 8 | CRYPTO-HYGIENE | fonctionnel | `crypto_recommendation` |
| 9 | REPORT | fonctionnel | `export_report` (Markdown téléchargeable) |
| 10 | MEMORY | fonctionnel | `memory_save`, `memory_recall`, `memory_forget` (mémoire persistante entre sessions) |
| 11 | WEB | fonctionnel | `web_search` (web public + dark web via Ahmia), `web_fetch` (lecture publique, anti-SSRF, `.onion` via Tor), `web_submit` (formulaire / inscription, **à valider**) |

Les tools font l'analyse déterministe (règles, regex, bases publiques) ; le modèle interprète,
priorise et rédige. Les analyseurs fonctionnent par motifs : ils produisent des faux positifs et
ratent ce qu'un motif ne peut pas voir. Chaque résultat le rappelle dans son champ `limits`.

Données envoyées à l'extérieur : les conversations vont à l'API Anthropic ; `cve_*` interroge le
NVD ; `check_dependencies` envoie à OSV.dev uniquement des noms et versions de paquets.

## Garde-fous

Ils sont dans le code ([backend/agent/guardrails.py](backend/agent/guardrails.py)), pas dans la
conversation : aucun message ne peut les désactiver.

1. **Filtre d'entrée** — une demande de fabrication de malware ou d'intrusion chez un tiers est
   refusée avant d'atteindre le modèle. C'est une heuristique par motifs : elle ne voit pas toutes
   les reformulations, la couche 3 prend le relais.
2. **Autorisation des tools** — tout appel de tool passe par `authorize_tool_call`. Un tool actif
   (qui se connecte à une cible) est refusé tant que l'utilisateur n'a pas déclaré cette cible dans
   l'onglet **cibles**, en cochant qu'il en est propriétaire ou autorisé. Le modèle ne dispose
   d'aucun tool pour faire cette déclaration à sa place. Les adresses lien-local (métadonnées
   cloud) sont toujours refusées.
3. **Politique immuable** — ajoutée en dernier au prompt système à chaque requête.
4. **Structure de RED-TEAM-EDU** — ses tools n'ont aucun paramètre de cible, et les labs générés
   ne publient leurs ports que sur `127.0.0.1`.
5. **Validation des actions sortantes** — un tool qui agit vers l'extérieur (`web_submit` :
   soumettre un formulaire, créer un compte) n'est jamais exécuté par le modèle. Il est mis en file
   d'attente et n'est lancé qu'après validation explicite de l'utilisateur dans l'onglet
   **actions**. L'agent ne peut pas s'auto-valider. `web_fetch` (lecture d'une page publique) refuse
   en plus toute cible qui se résout vers une adresse interne (loopback, réseau privé, lien-local).

Journal d'audit (onglet **audit**) : connexions réussies et échouées, déclarations et révocations
de cibles, appels de tools sensibles, blocages par garde-fou, refus du modèle, mise en file et
validation/refus des actions sortantes, suppressions de souvenirs.

## Autonomie, mémoire et web

- **Autonome** : face à une tâche composée, l'agent pose un plan court puis l'exécute seul, en
  enchaînant les tools (p. ex. `scan_code` → `check_dependencies` → `export_report`) sans rendre la
  main à chaque étape. Si un tool échoue, il diagnostique et réessaie avec une entrée corrigée. Il
  ne s'arrête pour te demander que dans trois cas : une information lui manque vraiment, une cible
  active n'est pas déclarée, ou une action sortante attend ta validation. `IMME_MAX_TOOL_ITERATIONS`
  borne le nombre d'étapes par tour (anti-boucle).
- **Mémoire persistante** (onglet **mémoire**) : l'agent enregistre de lui-même les faits durables
  (tes actifs, ta pile technique, tes préférences, les conclusions d'un audit, les points à suivre)
  et les retrouve d'une session à l'autre. Les souvenirs récents lui sont rappelés automatiquement.
  Aucun secret n'y est écrit en clair ; tu peux relire et supprimer chaque souvenir.
- **Web** : `web_search` cherche sur tout le web public (DuckDuckGo sans clé par défaut, ou SearXNG
  via `IMME_SEARCH_URL`) et renvoie titre, url et extrait par résultat ; l'agent enchaîne ensuite
  `web_fetch` sur les url pertinentes. `web_fetch` lit une page publique (titre, texte, formulaires,
  liens) — utile pour se documenter ou repérer le formulaire d'une page d'inscription. `web_submit`
  remplit et envoie un formulaire (créer un compte, s'inscrire), mais c'est une **action sortante** :
  elle est mise en file et n'est exécutée qu'après ta validation dans l'onglet **actions**. L'agent
  ne pré-remplit jamais un mot de passe, un code reçu ou un numéro de carte, et ne contourne pas les
  CAPTCHA.
- **Dark web (optionnel)** : `web_search` avec `onion=true` interroge les services `.onion` via
  **Ahmia** (moteur clearnet qui exclut les contenus abusifs) — pour la threat intel défensive
  (fuite de tes données/identifiants, chatter d'attaquants). Pour *ouvrir* une url `.onion` avec
  `web_fetch`, tu dois faire tourner **ton propre démon Tor** et renseigner `IMME_TOR_PROXY`
  (ex. `socks5h://127.0.0.1:9050`) ; sans ça, l'accès `.onion` est désactivé. Le cadre défensif
  reste le même : aucune aide à un achat illégal ou à une intrusion, et toute action sortante passe
  par ta validation.

## Ajouter un skill

1. Crée le dossier `backend/skills/mon_skill/` avec un `__init__.py` vide.
2. Ajoute `skill.py` qui expose une variable `SKILL` :

```python
from ..base import Skill, Tool, ToolContext


def mon_tool(args: dict, ctx: ToolContext) -> dict:      # sync ou async
    return {"resultat": args["texte"].upper()}


SKILL = Skill(
    name="mon_skill",
    title="MON-SKILL",
    description="Ce que fait le skill, en une phrase (affichée dans l'interface).",
    system_prompt="Quand utiliser le tool et comment restituer le résultat.",
    tools=[
        Tool(
            name="mon_tool",
            description="Ce que fait le tool et quand l'appeler.",
            input_schema={
                "type": "object",
                "properties": {"texte": {"type": "string"}},
                "required": ["texte"],
            },
            handler=mon_tool,
            sensitive=False,                    # True → chaque appel est inscrit à l'audit
        ),
    ],
)
```

3. Redémarre le serveur : le registre découvre le dossier tout seul.

Pour un tool **actif** (qui touche le réseau d'une cible), ajoute
`requires_authorized_target=True, target_param="host"` : le garde-fou exigera la déclaration de la
cible, sans autre code à écrire.

## Arborescence

```
backend/
  main.py            API FastAPI, flux SSE, service de l'interface
  config.py          lecture du .env
  auth.py            identifiant + mot de passe + clé maître, sessions, anti-bruteforce
  setup.py           assistant de configuration (hachages scrypt)
  db.py              SQLite : sessions, conversations, audit, cibles, mémoire, actions en attente
  audit.py           journal d'audit
  agent/
    loop.py          boucle d'agent (streaming, exécution des tools)
    guardrails.py    garde-fous codés en dur
    prompts.py       assemblage du prompt système
  skills/
    base.py          classes Skill / Tool, validation des entrées, registre dynamique
    <skill>/skill.py un dossier par skill
frontend/            index.html, style.css, app.js (vanilla, sans build)
tests/               pytest
```

## Choix techniques

- **Boucle d'agent maison sur le SDK `anthropic`** : contrôle exact du point où s'intercalent les garde-fous.
- **SSE sur `fetch`** : flux à sens unique suffisant pour la console, authentifié par le cookie de session.
- **Frontend vanilla** : aucune étape de build, servi par FastAPI, compatible avec une CSP stricte (`script-src 'self'`).
- **SQLite** : zéro service à installer ; une seule couche (`db.py`) à remplacer pour migrer.
- **scrypt (bibliothèque standard)** : hachage robuste sans dépendance supplémentaire.
- **Analyseurs déterministes dans les tools** : résultats reproductibles et testables sans appeler le modèle.
