# heimdall

<p align="center">
  <img src="docs/assets/banner.svg" alt="Heimdall : le Gjallarhorn, et les commandes heimdall init, scan et fix" width="656">
</p>

<p align="center"><sub><code>heimdall banner</code> l'anime dans votre terminal.</sub></p>

Local-first DevSecOps sentry. Deterministic secret interception, local agentic remediation (MCP/Ollama), and encrypted on-premise vault synchronization.

Heimdall est un outil **100 % local** (zéro trafic réseau à l'exécution) qui
empêche les secrets (mots de passe, clés API, clés privées) de finir dans Git.
Le scanner déterministe bloque ; le LLM local propose (en lecture seule, après
masquage) ; l'humain valide (`Y / N` — l'édition `E` n'est pas prise en charge
par `heimdall fix`). En CI, un secret en clair fait échouer le pipeline (`exit 1`).

> **Modèle de menace & que faire en cas de fuite** : voir
> [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) (révoquez toujours un secret
> exposé ; le retirer du code ne suffit pas).

## Démarrage rapide

```sh
heimdall init              # hook pre-commit + .env ignoré + premier scan
heimdall fix               # déplace les secrets vers .env (validation Y/N)
heimdall doctor            # vérifie Git, hook, Ollama, Vault, TLS et droits
```

Codes de sortie de `heimdall scan` : `0` (propre), `1` (secrets détectés),
`2` (erreur d'outillage).

### Coffre chiffré local (optionnel)

```sh
heimdall vault init                                              # clés, TLS, config
heimdall vault serve                                             # démarre le Vault
heimdall vault key create --project monprojet --scope read --expires-in 30d --save
heimdall vault push --project monprojet                          # envoie .env chiffré
heimdall run --project monprojet -- npm start                    # injection en mémoire
heimdall vault backup /chemin/absolu/vault-backup.db             # sauvegarde vérifiée
heimdall vault restore /chemin/absolu/vault-backup.db            # restauration (serveur arrêté ; --force si base existante : clés révoquées et secrets rotés le restent)
```

**Sauvegardez `~/.config/heimdall/server/server.env` dans un coffre séparé** :
sans lui, les sauvegardes `vault.db` sont définitivement illisibles.

Pour vérifier l'API manuellement sans exposer la clé dans `argv` :

```bash
read -rsp "Clé API: " HEIMDALL_API_KEY; echo
[[ "$HEIMDALL_API_KEY" =~ ^[A-Za-z0-9_-]{43,}$ ]] || { echo "clé API invalide" >&2; exit 1; }
umask 077
AUTH_HEADER="$(mktemp /tmp/heimdall-auth.XXXXXX)"
trap 'rm -f "$AUTH_HEADER"' EXIT INT TERM HUP
chmod 600 "$AUTH_HEADER"
printf 'header = "X-Heimdall-API-Key: %s"\n' "$HEIMDALL_API_KEY" > "$AUTH_HEADER"
unset HEIMDALL_API_KEY
curl --cacert /chemin/server.crt -K "$AUTH_HEADER" \
  https://127.0.0.1:8443/api/v1/secrets/demo/dev/DEMO_PASSWORD
```

## Installation

**Python 3.11 ou supérieur** (Python 3.10 n'est plus supporté). Installation
vérifiée par hashes SHA-256 :

```sh
python3 -m venv .venv
.venv/bin/python -m pip install --require-hashes -r requirements.lock
.venv/bin/python -m pip install -e . --no-deps --no-build-isolation
```

Windows : remplacer `.venv/bin/python` par `.venv\Scripts\python.exe`. Le
Vault serveur requiert un système POSIX (`0600` / `0700`).

### Vault Docker (Linux)

```sh
test ! -e .env || { echo ".env existe déjà : sauvegarder avant d'écraser" >&2; exit 1; }
install -m 600 .env.example .env
# Générer les valeurs selon docs/install.md §3 (umask 077, openssl rand,
# sudo chown -R --no-dereference 10001:"$(id -g)" data secrets && chmod 750/640).
# Exécuter les gardes docs/install.md §4 avant tout `up`, jamais en root hôte.
# Le compose fige `user: "10001:10001"`.
docker compose up -d --build
```

Guide complet : [`docs/install.md`](docs/install.md). En lancement manuel,
utilisez exclusivement `python -m heimdall.vault.app` avec
`HEIMDALL_VAULT_SSL_CERTFILE` et `HEIMDALL_VAULT_SSL_KEYFILE` en production.

## Usage & adoption CI

```sh
heimdall scan                                   # arbre de travail
heimdall scan --staged                          # blobs indexés (hook)
heimdall scan --ci --diff origin/main           # plage de commits en CI
heimdall scan --jobs 2                          # limite les processus d'analyse (défaut : 4 au plus)
heimdall scan --json                            # rapport JSON (heimdall.scan.v1)
heimdall scan --format sarif > results.sarif    # SARIF 2.1.0 (GitHub Security)
heimdall scan --write-baseline /chemin/externe/heimdall-baseline.json
heimdall scan --baseline /chemin/externe/heimdall-baseline.json
heimdall cold-start . --ci                      # premier scan complet
heimdall deep-scan . --ci                       # historique complet
heimdall doctor --json                          # diagnostic JSON (heimdall.doctor.v1)
heimdall banner                                 # anime le Gjallarhorn (--compact, --loop)
heimdall mcp --root .                           # serveur MCP stdio lecture seule
```

> **Baseline en CI** : les empreintes de la baseline dépendent de la clé HMAC
> locale (`HEIMDALL_SNIPPET_HMAC_KEY`, 64 caractères hex). Pour réutiliser une
> baseline sur un runner CI éphémère, passez une clé partagée via secret CI
> (`HEIMDALL_SNIPPET_HMAC_KEY` ou input `snippet-hmac-key` de `action.yml`) et
> stockez la baseline **hors du dépôt scanné** (anti-auto-attestation CWE-345).

- **pre-commit** : [`.pre-commit-hooks.yaml`](.pre-commit-hooks.yaml) fourni.
- **GitHub Action** : [`action.yml`](action.yml) composite (sortie SARIF native).
- **Modèles CI** : [`docs/ci/README.md`](docs/ci/README.md).
- **Référence CLI complète** : [`docs/cli.md`](docs/cli.md).

### Exception réseau documentée : `pip-audit`

Heimdall est **100 % local** : ni la CLI, ni le scanner, ni le serveur MCP ne
font d'appel réseau à l'exécution. Seule exception, **en CI uniquement**
(build-time) : `pip-audit` interroge PyPI avec les seuls noms/versions de
paquets installés (aucun code source ni secret). Preuve :
[`docs/security/zero-egress.md`](docs/security/zero-egress.md).

## Développement & vérification

```sh
.venv/bin/python -m pytest
.venv/bin/python scripts/ci_tests.py   # la même suite, un processus par cœur (CI)
.venv/bin/python -m pytest tests/test_secret_detection_benchmark.py -q
.venv/bin/ruff check heimdall tests scripts docker
.venv/bin/mypy heimdall tests/contracts/fastapi_contract_fixture.py scripts docker
.venv/bin/bandit -r heimdall scripts docker -q
.venv/bin/pip-audit --skip-editable   # seule exception réseau (PyPI CVE)
```

## Documentation

- [Modèle de menace utilisateur](docs/THREAT_MODEL.md)
- [Guide d'installation complet](docs/install.md)
- [CLI `heimdall scan` et commandes](docs/cli.md)
- [Hook pre-commit](docs/hook.md)
- [Serveur MCP stdio](docs/mcp-server.md)
- [Contrats OpenAPI / Finding / MCP](docs/contracts/vault-api.md)
- [Architecture & ADR](docs/adr/002-stack-python.md)
- [Rapports internes de tickets](docs/internal/)
- [Audit de sécurité](AUDIT_SECURITE.md)
- [Sécurité & signalement](SECURITY.md) — [Contribuer](CONTRIBUTING.md)

## Licence

Distribué sous licence [Apache 2.0](LICENSE). Voir [`NOTICE`](NOTICE) (incluant
l'attribution des motifs inspirés de Gitleaks, licence MIT).
