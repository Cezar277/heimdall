# T282 — preuve SAMM des droits 0600 sous Windows (V-07)

| Exigence | Menace STRIDE | Mise en œuvre | Vérification |
|---|---|---|---|
| Ne pas déclarer `0600` un fichier dont le mode est invérifiable | Divulgation d'informations | [Point unique de plateforme](https://github.com/Cezar277/heimdall/blob/04736b2bd8e780cac0bce7067ad31c35e6a9b81f/heimdall/vault/atomic.py#L869) et [contrôle fail-closed](https://github.com/Cezar277/heimdall/blob/04736b2bd8e780cac0bce7067ad31c35e6a9b81f/heimdall/vault/atomic.py#L883) | [Plateforme POSIX seule](https://github.com/Cezar277/heimdall/blob/04736b2bd8e780cac0bce7067ad31c35e6a9b81f/tests/test_user_friendly.py#L633) et [faux hors POSIX](https://github.com/Cezar277/heimdall/blob/04736b2bd8e780cac0bce7067ad31c35e6a9b81f/tests/test_user_friendly.py#L640) |
| Ne pas écrire la clé maîtresse sans protection | Divulgation d'informations | [Refus de `vault init`](https://github.com/Cezar277/heimdall/blob/04736b2bd8e780cac0bce7067ad31c35e6a9b81f/heimdall/cli/vault_setup.py#L90) | [Local et Docker, aucun fichier écrit](https://github.com/Cezar277/heimdall/blob/04736b2bd8e780cac0bce7067ad31c35e6a9b81f/tests/test_user_friendly.py#L652) |
| N'enregistrer une clé API hors POSIX qu'avec consentement | Divulgation d'informations et usurpation | [Refus sans drapeau](https://github.com/Cezar277/heimdall/blob/04736b2bd8e780cac0bce7067ad31c35e6a9b81f/heimdall/cli/vault_setup.py#L80) et [contrôle avant émission](https://github.com/Cezar277/heimdall/blob/04736b2bd8e780cac0bce7067ad31c35e6a9b81f/heimdall/cli/vault_keys.py#L200) | [Refus de login](https://github.com/Cezar277/heimdall/blob/04736b2bd8e780cac0bce7067ad31c35e6a9b81f/tests/test_user_friendly.py#L668), [consentement explicite](https://github.com/Cezar277/heimdall/blob/04736b2bd8e780cac0bce7067ad31c35e6a9b81f/tests/test_user_friendly.py#L682) et [aucune clé émise en cas de refus](https://github.com/Cezar277/heimdall/blob/04736b2bd8e780cac0bce7067ad31c35e6a9b81f/tests/test_user_friendly.py#L702) |
| Rendre visibles les fichiers non isolés | Divulgation d'informations | [Avertissement de pull](https://github.com/Cezar277/heimdall/blob/04736b2bd8e780cac0bce7067ad31c35e6a9b81f/heimdall/cli/vault_client.py#L633), [lecture de la clé](https://github.com/Cezar277/heimdall/blob/04736b2bd8e780cac0bce7067ad31c35e6a9b81f/heimdall/vault/client.py#L267) et [écriture par fix](https://github.com/Cezar277/heimdall/blob/04736b2bd8e780cac0bce7067ad31c35e6a9b81f/heimdall/remediation/env.py#L1052) | [Messages de pull](https://github.com/Cezar277/heimdall/blob/04736b2bd8e780cac0bce7067ad31c35e6a9b81f/tests/test_user_friendly.py#L731), [lectures averties](https://github.com/Cezar277/heimdall/blob/04736b2bd8e780cac0bce7067ad31c35e6a9b81f/tests/test_user_friendly.py#L756) et [fix toujours utilisable](https://github.com/Cezar277/heimdall/blob/04736b2bd8e780cac0bce7067ad31c35e6a9b81f/tests/test_user_friendly.py#L770) |

Limite : Windows est simulé depuis Linux dans les tests, sans essai sur une
machine Windows. Heimdall ne pose pas d'ACL restrictive.

Après une fusion squash, remplacer `<sha-final>` par le SHA du commit
fusionné sur `main`, depuis la racine du dépôt sous Linux ou WSL.
Si la fusion a décalé les lignes, ajuster les ancres avant de lancer les
vérifications et de publier la fiche mise à jour.

```bash
python scripts/repin_samm.py --sha <sha-final> --fiche docs/internal/t282-samm.md
python scripts/repin_samm.py --check --fiche docs/internal/t282-samm.md
```
