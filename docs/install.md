# Installation de Heimdall — Vault Docker et CLI locale

Ce guide est le chemin d'installation testé pour l'audit croisé. Il couvre :

1. le **Vault** dans un conteneur durci, lancé par `docker compose` ;
2. la **CLI locale** pour le premier scan et les commandes `heimdall vault`.

> **Périmètre réseau.** Le Vault est volontairement **loopback-only** : il
> n'accepte que les requêtes dont l'IP source est `127.0.0.1`, `::1` ou
> `localhost`, et refuse les autres en `403`. C'est une protection de
> sécurité, pas un défaut de configuration. Le compose utilise donc
> `network_mode: host` : le conteneur partage la boucle locale de l'hôte.
> Conséquence : **Linux uniquement** pour le Vault Docker (Docker Desktop
> macOS/Windows ne partage pas la loopback hôte). Ne jamais remplacer par un
> `ports: "8443:8443"` : la requête arriverait depuis le bridge Docker et
> serait rejetée en `403`.

> **Windows natif.** Les droits `0600` n'y sont pas applicables :
> `heimdall vault init` (avec ou sans `--docker`) est refusé. Utiliser Linux ou
> WSL. Comportement des autres commandes :
> [docs/cli.md](cli.md#commandes-vault-sous-windows).

## 1. Prérequis

- Linux x86_64 ou arm64.
- Docker Engine 24+ et Docker Compose v2 (`docker compose version`).
- `git`, `openssl`, `curl`, `gpg`.
- Python 3.11+ pour la CLI locale.
- Le port **8443** libre sur `127.0.0.1`.
- Environ 1 Go d'espace disque pour l'image et les données.

Vérification rapide :

```sh
docker --version
docker compose version
git --version
openssl version
python3 --version
```

## 2. Récupérer le dépôt

```sh
git clone https://github.com/Cezar277/heimdall.git
cd heimdall
# Révision auditée (voir docs/internal/t41-samm.md) : installation reproductible.
git checkout t41-audit
test "$(git rev-parse HEAD)" = "49bb5ccce63a102e1f00a075f1cd6c83dfbe366e" || {
  echo "tag t41-audit déplacé : révision non auditée" >&2
  exit 1
}
git rev-parse --short HEAD
```

## 3. Générer les secrets et le certificat TLS

> **Raccourci.** Depuis le dépôt, `heimdall vault init --docker .` fait tout ce
> paragraphe en une commande : `.env` (clé maîtresse, sel, pepper, clé HMAC
> serveur), `secrets/` (certificat EC P-256, SAN `127.0.0.1` et `::1`) et
> `data/`, en droits `0600`/`0700`, sans jamais écraser l'existant. Il configure
> aussi le client (`~/.config/heimdall/vault-ca.pem` : plus besoin de
> `--ca-cert`) et affiche les commandes `sudo chown` restantes. Sans Docker :
> `heimdall vault init` puis `heimdall vault serve`. La procédure manuelle
> ci-dessous reste la référence auditée.

Les secrets ne sont **jamais** commités : `.env` et `secrets/` sont ignorés
par Git. Les commandes ci-dessous créent des valeurs aléatoires et les
écrivent avec des permissions restrictives.

```sh
umask 077
test ! -L data && test ! -L secrets || {
  echo "data/ et secrets/ ne doivent pas être des liens symboliques" >&2
  exit 1
}
mkdir -p data secrets
# Re-vérification après création : ferme la fenêtre TOCTOU test -> mkdir.
test ! -L data && test ! -L secrets || {
  echo "data/ et secrets/ ne doivent pas être des liens symboliques" >&2
  exit 1
}
chmod 700 data secrets

ENV_TMP="$(mktemp .env.XXXXXX)"
trap 'rm -f "$ENV_TMP"' EXIT INT TERM HUP
chmod 600 "$ENV_TMP"
cat > "$ENV_TMP" <<ENV_FILE
HEIMDALL_VAULT_MASTER_KEY=$(openssl rand -base64 32)
HEIMDALL_VAULT_API_KEY_PEPPER=$(openssl rand -base64 32)
HEIMDALL_VAULT_KEK_SALT=$(openssl rand -base64 16)
ENV_FILE
mv -f "$ENV_TMP" .env
trap - EXIT INT TERM HUP

openssl req -x509 -newkey rsa:4096 -sha256 -days 365 -nodes \
  -keyout secrets/vault_tls_key.pem \
  -out secrets/vault_tls_cert.pem \
  -subj "/CN=127.0.0.1" \
  -addext "subjectAltName=IP:127.0.0.1" \
  -addext "keyUsage=digitalSignature,keyEncipherment" \
  -addext "extendedKeyUsage=serverAuth" \
  -addext "basicConstraints=critical,CA:FALSE"
chmod 600 secrets/vault_tls_cert.pem secrets/vault_tls_key.pem
# Le conteneur tourne en 10001:10001 figé (docker-compose.yml, pas de variable
# UID/GID) : transférer la propriété, mais garder l'hôte lecteur du certificat
# public (curl §5) via le groupe hôte + 640. La clé privée reste 600
# (conteneur seul). `data/` reste inscriptible conteneur uniquement ;
# la sauvegarde §8 utilise `sudo tar` (root lit tout, hôte non).
# Requiert sudo/root une seule fois ; `.env` reste possédé par l'hôte (lu par
# Compose côté hôte, pas besoin de chown).
# `chown` préserve les bits : pas de second `chmod` sans sudo (EPERM).
# Refuser tout lien interne avant le chown (le `test ! -L` ci-dessus ne couvre
# que la racine) et ne jamais déréférencer.
test -z "$(find data secrets -type l)" || {
  echo "lien symbolique interne refusé dans data/ ou secrets/" >&2
  exit 1
}
sudo chown -R --no-dereference 10001:"$(id -g)" data secrets
sudo chmod 750 data secrets
sudo chmod 640 secrets/vault_tls_cert.pem
sudo chmod 600 secrets/vault_tls_key.pem
# Re-vérification après chown : un lien planté entre les deux ne doit pas
# survivre dans le bind mount.
test -z "$(find data secrets -type l)" || {
  echo "lien symbolique interne refusé après chown" >&2
  exit 1
}
# Fail-fast : l'hôte doit lire le certificat public pour curl §5.
test -r secrets/vault_tls_cert.pem || {
  echo "certificat illisible côté hôte (groupe ?)" >&2
  exit 1
}
```

- `HEIMDALL_VAULT_MASTER_KEY` : clé aléatoire (comme ci-dessus) ou phrase de 7
  mots tirés au hasard, 32 octets minimum, **sans espaces de bord**. Les suites
  de clavier, répétitions et mots courants sont refusés. Elle dérive la KEK par
  Argon2id au démarrage.
- `HEIMDALL_VAULT_KEK_SALT` : sel public de 16 octets, à conserver avec la clé
  maîtresse. Le perdre rend les secrets existants illisibles.
- `HEIMDALL_VAULT_API_KEY_PEPPER` : pepper d'authentification, distinct de la
  clé maîtresse et de la KEK.
- `HEIMDALL_UID` / `HEIMDALL_GID` : supprimés — le conteneur tourne en
  `10001:10001` figé (`docker-compose.yml`, `Dockerfile:43-57`). Propriété
  `10001:groupe-hôte` + `750`/`640` (certificat public lisible pour curl §5,
  clé privée `600`) via `sudo chown -R --no-dereference 10001:"$(id -g)"`
  (ci-dessus, après refus des liens internes). Sauvegarde via `sudo tar`
  (§8). L'entrypoint refuse toujours `euid == 0` ou `egid == 0` en défense
  en profondeur (ex. `docker compose run --user 0`).

> **Sauvegarde.** Sauvegardez `.env` et `secrets/` dans un coffre séparé. Sans
> eux, la base `data/vault.db` est définitivement illisible.

## 4. Démarrer le Vault

Refuser explicitement une installation lancée en root côté hôte. Le conteneur
tourne en `10001:10001` figé (`docker-compose.yml`) : même un `docker compose
up` direct sans ce § ne peut pas démarrer en root — aucun `user:` résolvable
en `0`, l'entrypoint refuse `euid == 0 || egid == 0` en défense en profondeur
(ex. `docker compose run --user 0`).

```sh
[ "$(id -u)" != "0" ] || {
  echo "installation en root refusée : utiliser un compte non privilégié" >&2
  exit 1
}
for f in .env.??????; do
  [ -e "$f" ] && { echo "fichier .env temporaire résiduel : $f" >&2; exit 1; }
done
docker compose up -d --build
docker compose ps
```

Attendu : le service `vault` est `Up ... (healthy)`. Les logs ne doivent
contenir aucun secret :

```sh
docker compose logs --tail=50 vault
```

Le premier démarrage crée `data/vault.db` et applique les migrations
additives. Le conteneur tourne en lecture seule (hors `data/` et `/tmp`),
sans privilèges (`cap_drop: ALL`, `no-new-privileges`), avec un utilisateur
non root. Le bytecode Python est compilé pendant le build (#333) : modifier un
`.py` dans un conteneur n'a donc aucun effet, il faut reconstruire l'image.

## 5. Vérifier la santé

```sh
curl --cacert secrets/vault_tls_cert.pem \
  https://127.0.0.1:8443/api/v1/health
# {"status":"ok"}
```

Le healthcheck du conteneur vérifie le certificat local et le endpoint
`/api/v1/health`. En cas d'échec, voir la section Dépannage.

## 6. Créer une clé API et un premier secret

La clé API est affichée **une seule fois**. Copiez-la immédiatement dans un
gestionnaire de secrets ou une variable d'environnement de votre shell.

```sh
docker compose exec -T vault heimdall vault key create --project demo
```

Exemple de sortie (la clé réelle sera différente) :

```text
Clé API de projet émise — affichée UNE SEULE FOIS, à copier maintenant :
<cle-api-a-copier>
Identifiant : key_...
Projet      : demo
```

Puis, depuis l'hôte. La clé ne doit **jamais** apparaître dans `argv`
(`ps aux`, `/proc/<pid>/cmdline`) ni dans l'historique shell : on la lit sans
écho, on écrit un fichier d'en-tête `600`, puis `curl -K` lit ce fichier.

```bash
read -rsp "Clé API: " HEIMDALL_API_KEY; echo
[[ "$HEIMDALL_API_KEY" =~ ^[A-Za-z0-9_-]{43,}$ ]] || {
  echo "clé API invalide" >&2
  exit 1
}
umask 077
AUTH_HEADER="$(mktemp /tmp/heimdall-auth.XXXXXX)"
trap 'rm -f "$AUTH_HEADER"' EXIT INT TERM HUP
chmod 600 "$AUTH_HEADER"
printf 'header = "X-Heimdall-API-Key: %s"\n' "$HEIMDALL_API_KEY" \
  > "$AUTH_HEADER"
unset HEIMDALL_API_KEY

curl --cacert secrets/vault_tls_cert.pem \
  -K "$AUTH_HEADER" \
  -H 'Content-Type: application/json' \
  -d '{"project":"demo","env":"dev","name":"DEMO_PASSWORD","value":"valeur-de-demonstration"}' \
  https://127.0.0.1:8443/api/v1/secrets

curl --cacert secrets/vault_tls_cert.pem \
  -K "$AUTH_HEADER" \
  https://127.0.0.1:8443/api/v1/secrets/demo/dev/DEMO_PASSWORD

rm -f "$AUTH_HEADER"
trap - EXIT INT TERM HUP
```

Attendu : `201` puis `200` avec la valeur. Le journal d'audit est consultable
sans exposer les valeurs :

```sh
docker compose exec -T vault heimdall vault audit list --limit 5
```

## 7. Premier scan avec la CLI locale

Le scan est une opération de la CLI locale : il n'est pas exposé par le
conteneur Vault. Installez la CLI dans un venv dédié, avec le lock runtime
hashé. Toute modification locale impose un nouveau `checkout` du SHA audité ;
l'archivage snapshot vérifie l'intégrité de l'arbre avant et après extraction :

```sh
set -euo pipefail
python3 -m venv .venv
.venv/bin/pip install --require-hashes -r requirements-runtime.lock
test -z "$(git status --porcelain)" || {
  echo "arbre de travail modifié : installer uniquement la révision auditée" >&2
  exit 1
}
SHA_PRE="$(git rev-parse HEAD)"
D_SNAP="$(mktemp -d /tmp/heimdall-snap.XXXXXX)"
trap 'rm -rf "$D_SNAP"' EXIT
git archive HEAD | tar -x -C "$D_SNAP" || {
  echo "archivage snapshot échoué" >&2
  exit 1
}
test "$(git rev-parse HEAD)" = "$SHA_PRE" || {
  echo "HEAD modifiée pendant l'archivage" >&2
  exit 1
}
test -z "$(git status --porcelain)" || {
  echo "arbre altéré pendant l'archivage" >&2
  exit 1
}
.venv/bin/pip install --no-deps --no-build-isolation "$D_SNAP"
.venv/bin/heimdall --version
```

Test sur un dépôt propre (le scanner exige une base Git) :

```sh
set -euo pipefail
D_SNAP="${D_SNAP:-}"
D_CLEAN="$(mktemp -d /tmp/heimdall-clean.XXXXXX)"
trap 'rm -rf "${D_SNAP:-}" "$D_CLEAN"' EXIT
cd "$D_CLEAN" || exit 1
git init -q
/path/vers/heimdall/.venv/bin/heimdall scan .
# exit 0 : aucun secret détecté
```

Test positif avec un faux secret clairement factice :

```sh
printf 'AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n' > demo.txt
git add demo.txt
/path/vers/heimdall/.venv/bin/heimdall scan .
# exit 1 : 1 secret détecté, valeur jamais affichée en clair
```

Le scan est en lecture seule sur le dépôt. La seule écriture est la clé
d'empreinte locale, hors dépôt, sous `$XDG_DATA_HOME/heimdall/`.

## 8. Opérations courantes

### Logs et état

```sh
docker compose ps
docker compose logs --tail=100 vault
docker compose exec -T vault heimdall vault audit verify
```

### Arrêt / redémarrage

```sh
docker compose stop
docker compose start
```

### Mise à jour

```sh
git fetch origin
git checkout t41-audit   # même tag audité qu'au §2
test "$(git rev-parse HEAD)" = "49bb5ccce63a102e1f00a075f1cd6c83dfbe366e" || {
  echo "tag t41-audit déplacé : révision non auditée" >&2
  exit 1
}
git rev-parse --short HEAD
docker compose build --pull
docker compose up -d
```

Les migrations de base sont additives ; sauvegardez `data/` avant une mise à
jour importante. L'image de base est épinglée par digest dans le `Dockerfile` :
pour la mettre à jour, relever le digest avec
`docker buildx imagetools inspect python:3.12-slim`, remplacer les deux
`FROM ...@sha256:...`, puis reconstruire et rejouer le test à froid.

### Sceller le journal d'audit après la mise à jour (#287)

Une base créée avant la signature des états de chaîne doit être scellée **une
seule fois**, serveur arrêté et base sauvegardée. Exporter les mêmes variables
que le serveur (`HEIMDALL_VAULT_AUDIT_HMAC_KEY`, ou à défaut la KEK ou la paire
clé maîtresse et sel), puis :

```sh
heimdall vault audit seal --db-path <chemin absolu de la base>
heimdall vault audit verify --db-path <chemin absolu de la base>
```

Sans cette étape le serveur fonctionne, mais `verify` échoue et `rotate-kek` est
refusé. Après `vault init`, les variables sont dans
`~/.config/heimdall/server/server.env`. Avec Docker, lancer la commande avec un
compte autorisé à écrire `data/vault.db`.

### Sauvegarde chiffrée

La sauvegarde contient la clé maîtresse, le pepper et la clé TLS : elle doit
être chiffrée avant d'être écrite sur disque.

La base SQLite doit être **quiescente** : arrêter le Vault avant la copie,
sinon une sauvegarde à chaud peut être déchirée ou exclure des transactions.

```sh
set -euo pipefail
docker compose stop vault || exit 1
trap 'docker compose start vault' EXIT INT TERM HUP
if ls data/vault.db-* >/dev/null 2>&1; then
  echo "WAL/SHM résiduel : arrêt incomplet, sauvegarde refusée" >&2
  exit 1
fi
umask 077
F="${HOME}/heimdall-backup-$(date +%F-%H%M).tgz.gpg"
test ! -e "$F" || {
  echo "archive déjà existante : $F (attendre la prochaine minute)" >&2
  exit 1
}
# `data/` est 750 propriétaire 10001 : seul root peut tout lire pour tar.
sudo tar --exclude='data/vault.db-*' -czf - data .env secrets \
  | gpg --symmetric --cipher-algo AES256 --output "$F"
chmod 600 "$F"
trap - EXIT INT TERM HUP
docker compose start vault
```

Restauration (après `docker compose down`) — inspecter avant d'extraire,
confinée à `data/`, `.env`, `secrets/` (GNU tar retire les `/` initiaux par
défaut ; ne jamais ajouter `-P`/`--absolute-names`) avec refus automatisé
des membres inattendus :

```sh
set -euo pipefail
BK="${HOME}/heimdall-backup-AAAA-MM-JJ.tgz.gpg"
T="$(mktemp /tmp/heimdall-restore.XXXXXX)"
trap 'rm -f "$T"' EXIT INT TERM HUP
chmod 600 "$T"
gpg --output "$T" --decrypt "$BK"
tar -tzf "$T" | grep -Ev '^(\./)?(data(/|$)|secrets(/|$)|\.env$)' && {
  echo "membre inattendu dans l'archive : restauration refusée" >&2
  exit 1
}
tar -tzf "$T" | grep -E '(^/|\.\.)' && {
  echo "chemin absolu ou '..' refusé" >&2
  exit 1
}
# Archive vide refusée : grep -Ev ne voit rien et laisserait passer.
tar -tzf "$T" | grep -Eq '^(\./)?data/' || {
  echo "archive sans data/ : restauration refusée" >&2
  exit 1
}
tar -tzf "$T" | grep -Eq '^(\./)?secrets/' || {
  echo "archive sans secrets/ : restauration refusée" >&2
  exit 1
}
tar -tzf "$T" | grep -Eq '^(\./)?\.env$' || {
  echo "archive sans .env : restauration refusée" >&2
  exit 1
}
# Ne jamais écraser l'existant sans sauvegarde explicite (disponibilité :
# écraser .env rend data/vault.db illisible). Comme le quickstart et le
# dépannage, refuser si .env/secrets/data existent déjà.
test ! -e .env && test ! -e secrets && test ! -e data || {
  echo "existant : sauvegarder puis rm -rf data secrets .env avant restauration" >&2
  exit 1
}
# `--no-absolute-filenames` explicite quand supporté (bsdtar), repli GNU tar
# (retire les `/` initiaux par défaut, jamais -P) ; un seul déchiffrement.
# Extraction en root : restaure la propriété 10001:groupe-hôte du §3.
# Capacité testée avant (jamais de `2>/dev/null` qui masquerait une archive
# corrompue ou un disque plein).
if tar --help | grep -q no-absolute-filenames; then
  sudo tar --no-absolute-filenames --exclude='.git/*' -xzf "$T" data .env secrets
else
  sudo tar --exclude='.git/*' -xzf "$T" data .env secrets
fi
# Refuser les liens internes apportés par l'archive (comme au §3).
test -z "$(find data secrets -type l)" || {
  echo "lien symbolique interne refusé après restauration" >&2
  exit 1
}
rm -f "$T"
trap - EXIT INT TERM HUP
```

`gpg --symmetric` utilise un chiffrement authentifié (MDC) : une archive
altérée est refusée au déchiffrement. Le nom de fichier est figé dans `F` pour
que le `chmod` porte sur exactement le fichier écrit, même à cheval sur minuit.
L'archive est écrite dans `$HOME`, **jamais dans le dépôt** : même chiffrée,
elle contient la clé maîtresse, le pepper et la clé TLS. Ne jamais conserver
l'archive `.tgz` en clair.

### Clé maîtresse refusée au démarrage (#284)

Une installation antérieure dont la clé maîtresse est trop prévisible est
désormais refusée par le serveur. **Ne pas modifier la clé dans `.env` à la
main** : les secrets existants deviendraient illisibles. La remplacer par une
rotation, serveur arrêté et base sauvegardée :

1. exporter `HEIMDALL_VAULT_OLD_MASTER_KEY` et `HEIMDALL_VAULT_OLD_KEK_SALT`
   (valeurs actuelles), puis `HEIMDALL_VAULT_NEW_MASTER_KEY` et
   `HEIMDALL_VAULT_NEW_KEK_SALT` (nouvelles) ;
2. exporter `HEIMDALL_VAULT_AUDIT_HMAC_KEY`, obligatoire ; si le serveur n'en
   avait pas, migrer d'abord le journal avec `heimdall vault audit rekey` (voir
   son `--help`) ; un journal non encore scellé (#287) demande `audit seal`
   avant, lancé sans la nouvelle clé d'audit ;
3. lancer `heimdall vault rotate-kek --db-path <chemin absolu de la base>` ;
4. reporter la nouvelle clé et le nouveau sel dans `.env`, puis redémarrer.

Avec Docker, `data/vault.db` appartient à l'UID 10001 : lancer ces commandes
avec un compte autorisé à l'écrire.

### Réinitialisation (destructif)

```sh
docker compose down
rm -rf data
docker compose up -d --build
```

Cette commande supprime la base et les secrets qu'elle contient. Les clés API
et les valeurs sont perdues.

## 9. Dépannage

| Symptôme | Cause probable | Correction |
|---|---|---|
| `403` sur `https://127.0.0.1:8443` | Le conteneur n'est pas en `network_mode: host` ou un port mapping a été ajouté | Garder `network_mode: host`, supprimer `ports` |
| `Connection refused` | Conteneur arrêté ou port 8443 occupé | `docker compose ps`, `ss -ltnp \| grep 8443`, `docker compose logs vault` |
| `TLS obligatoire en production` | `secrets/vault_tls_cert.pem` ou `vault_tls_key.pem` absent | Régénérer les fichiers de l'étape 3 |
| `HEIMDALL_VAULT_API_KEY_PEPPER est obligatoire` | `.env` absent, vide ou non chargé | `test ! -e .env`, `install -m 600 .env.example .env`, remplir via §3, `docker compose up -d` |
| `Permission denied` sur `/data` | `data/` non possédé par `10001:groupe-hôte` | `test -z "$(find data secrets -type l)"`, `sudo chown -R --no-dereference 10001:"$(id -g)" data secrets`, `sudo chmod 750 data secrets`, `test -r secrets/vault_tls_cert.pem` |
| `refus: le conteneur Vault ne doit pas tourner en root` | surcharge `--user 0` manuelle | Ne jamais surcharger `user:` (figé à `10001:10001` dans le compose) |
| `data/ et secrets/ ne doivent pas être des liens symboliques` | Un lien a été créé avant l'installation | Supprimer le lien et recréer un répertoire réel (`rm data && mkdir data`, idem `secrets`) |
| `docker compose config --quiet` échoue | `.env` ou secrets manquants | Créer les fichiers de l'étape 3 |
| Le healthcheck reste `unhealthy` | Certificat sans SAN `127.0.0.1` ou service pas prêt | Vérifier `openssl x509 -in secrets/vault_tls_cert.pem -text -noout`, logs |
| `scan impossible` (exit 2) | Répertoire sans base Git ou fichier illisible | `git init` dans le répertoire de test, vérifier les permissions |

Commandes de diagnostic utiles :

```sh
docker compose config --quiet   # valide sans imprimer les secrets de .env
docker compose logs --tail=100 vault
docker compose exec -T vault id
docker compose exec -T vault ls -ld /data /run/secrets
```

> N'utilisez **pas** `docker compose config` sans `--quiet` dans un terminal
> partagé ou un log : il imprime les valeurs de `.env`, donc les secrets.

## 10. Sécurité

- Le Vault n'écoute que sur `127.0.0.1:8443`. Ne jamais l'exposer sur une
  interface réseau publique.
- Le conteneur est non root figé (`user: "10001:10001"`, `USER 10001:10001`),
  en lecture seule, avec `cap_drop: ALL`,
  `no-new-privileges` et des limites de processus/mémoire.
- Les secrets arrivent par `.env` (permissions `600`) et `secrets/`
  (permissions restrictives), jamais dans l'image ni dans un commit.
- Le certificat fourni est auto-signé pour un usage local. Pour un déploiement
  réel, fournissez un certificat émis par votre autorité interne, toujours
  avec le SAN `IP:127.0.0.1`.
- La CLI n'approuve que la CA du Vault, jamais le magasin système. Sans
  `heimdall vault init`, désignez-la avec `--ca-cert` ou
  `HEIMDALL_VAULT_CA_CERT` (ici `secrets/vault_tls_cert.pem`), sinon la
  connexion est refusée ([détail](cli.md#certificat-approuvé-par-le-client-vault-285)).
- Les dépendances runtime sont installées depuis
  `requirements-runtime.lock` avec vérification de hashes SHA-256.
- Le scan ne transmet aucun contenu à un service externe : tout est local.
- **`network_mode: host` élargit le blast radius** : une compromission du
  Vault donne accès au loopback de l'hôte (par exemple Ollama sur
  `127.0.0.1`). Restreindre le groupe `docker` (équivalent root) et ne
  colocaliser aucun service sensible sur la loopback de la même machine.
- **`docker inspect` expose les secrets** : les variables de `.env` sont
  lisibles par tout membre du groupe `docker` via `docker inspect
  heimdall-vault` ou `/proc/<pid>/environ`, même si `.env` est en `600`.
  Réserver l'accès Docker aux administrateurs ; une évolution future pourra
  passer par des fichiers `/run/secrets` plutôt que par l'environnement.

### Mode local ou Docker : qui peut lire quoi (V-03)

| Lecteur | Mode local (`vault init`) | Mode Docker (`vault init --docker`) |
|---|---|---|
| Code lancé sous votre compte, dont les processus de `heimdall run` | `server.env` (clé maîtresse) et `vault.db` | `.env` (clé maîtresse), mais pas `data/vault.db` (UID `10001`) |
| Membre du groupe `docker` (équivalent root) | tout | tout, dont les secrets via `docker inspect` |
| Autre compte sans privilège | rien (`0600`) | rien |

`heimdall run` ne transmet pas la clé maîtresse par l'environnement, ce qui
n'isole pas les fichiers. Dans les deux modes, un processus sous votre compte
peut aussi lire la clé API cliente `vault.key` et interroger le Vault. Si
l'isolation est requise, exécuter le Vault sous un compte Unix dédié, dont les
fichiers ne sont pas lisibles par le compte qui lance vos commandes. Risque
résiduel et pistes : [risques acceptés](security/risks.md#limites-acceptées-issues-du-pentest).

### Constats du pentest clos par décision (#283)

- **I-02** : les secrets injectés par `heimdall run` sont lisibles dans
  `/proc/<pid>/environ` par le même compte et `root`. C'est inhérent à
  l'injection par variables d'environnement ; aucun changement de code.
- **C-01** : `network_mode: host` est conservé pour la garde loopback ; aucun
  changement de code. Ne pas le remplacer par une redirection de port avec
  confiance en `X-Forwarded-For`.

Détail : [limites acceptées](security/risks.md#limites-acceptées-issues-du-pentest).

## 11. Preuves et test à froid

- Preuves SAMM et commandes vérifiées : [`docs/internal/t41-samm.md`](internal/t41-samm.md).
- Protocole et résultats du test à froid : [`docs/internal/t122-cold-test.md`](internal/t122-cold-test.md).
- En cas de blocage, ouvrez un ticket avec la sortie de
  `docker compose logs --tail=100 vault` et la commande exacte utilisée.
