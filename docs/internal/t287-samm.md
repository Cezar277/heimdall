# T287 — preuve SAMM de l'intégrité des chaînes d'audit (V-21)

| Exigence | Menace STRIDE | Mise en œuvre | Vérification |
|---|---|---|---|
| Signer l'état des deux chaînes | Altération et répudiation | [Contenu signé](https://github.com/Cezar277/heimdall/blob/025fe01d239aff38375d7a4e8b661ba07e198882/heimdall/vault/audit.py#L317-L333) et [vérification](https://github.com/Cezar277/heimdall/blob/025fe01d239aff38375d7a4e8b661ba07e198882/heimdall/vault/audit.py#L949-L957) | [Troncature, flux vidé, champs falsifiés](https://github.com/Cezar277/heimdall/blob/025fe01d239aff38375d7a4e8b661ba07e198882/tests/test_vault_audit.py#L1052-L1135) |
| Ne jamais blanchir une altération | Répudiation | [Écriture chaînée sur la queue signée](https://github.com/Cezar277/heimdall/blob/025fe01d239aff38375d7a4e8b661ba07e198882/heimdall/vault/audit.py#L814-L831) et [liens contrôlés avant purge](https://github.com/Cezar277/heimdall/blob/025fe01d239aff38375d7a4e8b661ba07e198882/heimdall/vault/audit.py#L698-L754) | [Rétention après suppression](https://github.com/Cezar277/heimdall/blob/025fe01d239aff38375d7a4e8b661ba07e198882/tests/test_vault_audit.py#L1141-L1146) |
| Migrer une base existante | Altération | [Colonnes additives](https://github.com/Cezar277/heimdall/blob/025fe01d239aff38375d7a4e8b661ba07e198882/heimdall/vault/database.py#L1260-L1275) et [scellement explicite](https://github.com/Cezar277/heimdall/blob/025fe01d239aff38375d7a4e8b661ba07e198882/heimdall/vault/audit.py#L999-L1027) | [Migration et refus de sceller](https://github.com/Cezar277/heimdall/blob/025fe01d239aff38375d7a4e8b661ba07e198882/tests/test_vault_audit.py#L1163-L1206) |
| Ne pas sur-promettre | — | [Contrat](https://github.com/Cezar277/heimdall/blob/025fe01d239aff38375d7a4e8b661ba07e198882/docs/contracts/vault-api.md#L383-L411) | [Procédure de mise à jour](https://github.com/Cezar277/heimdall/blob/025fe01d239aff38375d7a4e8b661ba07e198882/docs/install.md#L351-L366) |

Limites : la restauration d'un ancien instantané cohérent ou l'effacement total
restent indétectables sans ancre externe, dont l'export n'est pas automatisé. La
procédure n'a pas été essayée sur une installation Docker.

Après une fusion squash, remplacer `<sha-final>` par le SHA du commit
fusionné sur `main`, depuis la racine du dépôt sous Linux ou WSL.
Si la fusion a décalé les lignes, ajuster les ancres avant de lancer les
vérifications et de publier la fiche mise à jour.

```bash
python scripts/repin_samm.py --sha <sha-final> --fiche docs/internal/t287-samm.md
python scripts/repin_samm.py --check --fiche docs/internal/t287-samm.md
```
