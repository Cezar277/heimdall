# Modèles CI headless (#37)

Heimdall fournit deux modèles de pipeline à copier dans le dépôt à protéger :

- [`github-actions.yml`](github-actions.yml) pour GitHub Actions ;
- [`gitlab-ci.yml`](gitlab-ci.yml) pour GitLab CI.

Les deux exécutent le même verdict :

```sh
heimdall scan --ci --diff "origin/<branche-cible>" --no-allowlist --strict --json
```

## Ce que fait le mode `--ci --diff REF`

- **Différentiel** : chaque commit de `REF..HEAD` est comparé à ses parents,
  ou à un arbre vide pour un commit racine. Une fusion ne signale que
  les blobs modifiés par rapport à tous ses parents. Le parcours suit les
  branches fusionnées et détecte aussi un secret retiré dans un commit suivant.
- **Headless** : aucun dialogue, aucun LLM, aucun réseau. Le verdict est le
  code de sortie : `0` propre, `1` secret(s) détecté(s), `2` erreur
  d'outillage (historique incomplet, référence absente, blob illisible…).
- **Sans exclusion de chemin** : `vendor/`, les lockfiles et les fichiers
  générés sont scannés s'ils changent. Un binaire connu est refusé (code 2),
  jamais sauté en silence.
- **Borné** : 1 000 commits, 10 000 changements avant déduplication,
  1 000 blobs analysés, 1 Mio par blob, 32 Mio cumulés, 10 000 Findings et
  120 s. Tout dépassement entraîne le code 2.
- **JSON** : `--json` écrit le contrat `heimdall.scan.v1` sur stdout, avec
  `scope: "diff"`. `finding_commits` donne le SHA correspondant à chaque
  finding, dans le même ordre. Les valeurs sont représentées par des empreintes HMAC.

## Les quatre pièges à éviter

1. **Clone superficiel** : le scan sort en 2, même si les deux références
   sont disponibles. Les modèles imposent
   `fetch-depth: 0` (GitHub) et `GIT_DEPTH: "0"` (GitLab). Ne pas les
   retirer pour gagner du temps : un job vert sur un historique incomplet
   serait un faux négatif.
2. **Référence égale à `HEAD`** : `--diff HEAD` produit une plage vide et
   donc un verdict 0. Ce n'est pas un scan complet : utiliser la branche
   cible (`origin/main`, `origin/$CI_MERGE_REQUEST_TARGET_BRANCH_NAME`).
3. **Allowlist du dépôt** : en `--ci`, un `heimdall.toml` du dépôt scanné ne
   peut pas s'auto-attester. Les modèles utilisent `--no-allowlist` (verdict
   maximal). Pour une allowlist d'équipe, utiliser `--config` vers un fichier
   **hors du dépôt** :

   ```sh
   heimdall scan --ci --diff origin/main \
     --config /opt/heimdall/allowlist.toml --json
   ```
4. **Historique hors plage** : utiliser `heimdall deep-scan --ci` (#108–#110)
   pour auditer aussi les commits déjà intégrés et les autres références.
   Préférer le squash-merge pour éviter de transférer les commits intermédiaires
   dans la branche cible.

## Digests publics et allowlist externe (#298)

Un digest Docker, un `--hash=sha256:…` de lockfile ou un SHA de commit
GitHub Actions reste **bloquant (`exit 1`)** sans allowlist. Le `WARN` affiché
sur stderr en `--json`/`--ci` donne le type, le fichier et la ligne, sans
révéler la valeur, et rappelle la procédure `exact_keywords`. Heimdall ne
vérifie pas ces digests par le réseau et ne les ignore jamais sur leur seul
label.

Après vérification humaine, provisionner hors du dépôt une règle limitée par
`paths`, `secret_types = ["high_entropy_hex"]` et le digest exact dans
`exact_keywords`, puis l'utiliser explicitement :

```sh
heimdall scan --ci --diff origin/main \
  --config /tmp/heimdall-allowlist.toml --json .
```

Ne jamais utiliser le `heimdall.toml` du dépôt scanné pour s'auto-attester.
Le gabarit local/CI complet est documenté dans [README.md](../../README.md)
et [../cli.md](../cli.md) ; les limites de détection sont dans
[../scanner-entropy.md](../scanner-entropy.md).

## GitHub Actions

Copier [`github-actions.yml`](github-actions.yml) dans
`.github/workflows/heimdall.yml`, puis remplacer `<sha>` par un commit
Heimdall vérifié (jamais une branche mobile). Le workflow :

- se déclenche sur `pull_request` (pas de `pull_request_target`) ;
- demande seulement `contents: read` ;
- épingle `actions/checkout` par SHA ;
- compare `origin/$BASE_REF` (`BASE_REF` fourni via `env:`, jamais interpolé dans `run:`) à `HEAD` ;
- écrit le JSON dans le journal via `tee`, avec `set -o pipefail` pour que
  l'exit 1/2 échoue bien l'étape.

## GitLab CI

Inclure [`gitlab-ci.yml`](gitlab-ci.yml) dans `.gitlab-ci.yml`, puis
remplacer `<sha>`. Le job :

- ne s'exécute que sur `merge_request_event` ;
- impose `GIT_DEPTH: "0"` et recharge la branche cible ;
- compare `origin/$CI_MERGE_REQUEST_TARGET_BRANCH_NAME` à `HEAD` ;
- publie `heimdall-scan.json` en artefact même en cas d'échec
  (`when: always`).

## Vérifier localement

```sh
git fetch origin main
heimdall scan --ci --diff origin/main --no-allowlist --strict --json
echo $?   # 0 propre, 1 secret, 2 outillage
```

Les tests `tests/test_cli_scan_diff.py` vérifient le code 1 pour un secret
synthétique ajouté puis retiré, le code 0 pour une branche propre et le
code 2 quand l'historique est incomplet ou dépasse les bornes.
