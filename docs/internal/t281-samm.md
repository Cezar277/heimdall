# T281 — preuve SAMM de l'isolation des rejets d'audit (V-08)

| Exigence | Menace STRIDE | Mise en œuvre | Vérification |
|---|---|---|---|
| Des requêtes non authentifiées ne purgent jamais les accès | Répudiation | [Liste d'autorisation du flux access, commune aux deux journaux](https://github.com/Cezar277/heimdall/blob/143414f5d0b67e7fd878011a364ce9599531b1e0/heimdall/vault/audit.py#L206) | [Flot en mémoire](https://github.com/Cezar277/heimdall/blob/143414f5d0b67e7fd878011a364ce9599531b1e0/tests/test_vault_audit.py#L999) et [flot SQLite](https://github.com/Cezar277/heimdall/blob/143414f5d0b67e7fd878011a364ce9599531b1e0/tests/test_vault_audit.py#L1004) |
| Les refus d'une clé valide restent tracés dans access | Répudiation | [Décision par key_id](https://github.com/Cezar277/heimdall/blob/143414f5d0b67e7fd878011a364ce9599531b1e0/heimdall/vault/audit.py#L206) et [événement interne de rotation](https://github.com/Cezar277/heimdall/blob/143414f5d0b67e7fd878011a364ce9599531b1e0/heimdall/cli/vault_keys.py#L771) | [403, 404, 409 et 400 authentifiés](https://github.com/Cezar277/heimdall/blob/143414f5d0b67e7fd878011a364ce9599531b1e0/tests/test_vault_audit.py#L1010) et [rotation auditée](https://github.com/Cezar277/heimdall/blob/143414f5d0b67e7fd878011a364ce9599531b1e0/tests/test_vault_kek_rotation.py#L1142) |
| Borner un flot de Host forgés sans toucher au budget authentifié | Déni de service | [TrustedHost sous le limiteur](https://github.com/Cezar277/heimdall/blob/143414f5d0b67e7fd878011a364ce9599531b1e0/heimdall/vault/app.py#L1436) | [400 puis 429](https://github.com/Cezar277/heimdall/blob/143414f5d0b67e7fd878011a364ce9599531b1e0/tests/test_vault_audit.py#L1031) et [budget authentifié intact](https://github.com/Cezar277/heimdall/blob/143414f5d0b67e7fd878011a364ce9599531b1e0/tests/test_vault_review_regressions.py#L120) |

Limites : chaque `429` est toujours écrit dans le flux `rejection` (borné), la
charge d'écriture SQLite reste un risque résiduel. Les événements antérieurs
ne sont pas reclassés.

Après une fusion squash, remplacer `<sha-final>` par le SHA du commit
fusionné sur `main`, depuis la racine du dépôt sous Linux ou WSL.
Si la fusion a décalé les lignes, ajuster les ancres avant de lancer les
vérifications et de publier la fiche mise à jour.

```bash
python scripts/repin_samm.py --sha <sha-final> --fiche docs/internal/t281-samm.md
python scripts/repin_samm.py --check --fiche docs/internal/t281-samm.md
```
