# T286 — preuve SAMM du budget de débit par projet (V-12)

| Exigence | Menace STRIDE | Mise en œuvre | Vérification |
|---|---|---|---|
| Borner le débit d'un projet, quel que soit son nombre de clés | Déni de service | [Budgets d'une requête authentifiée](https://github.com/Cezar277/heimdall/blob/cd96be4e2e16ab7c81738e601c5edf85b811547f/heimdall/vault/ratelimit.py#L106-L125) et [réglage `rate_limit_per_project`](https://github.com/Cezar277/heimdall/blob/cd96be4e2e16ab7c81738e601c5edf85b811547f/heimdall/vault/app.py#L799) | [N clés d'un projet plafonnées](https://github.com/Cezar277/heimdall/blob/cd96be4e2e16ab7c81738e601c5edf85b811547f/tests/test_vault_ratelimit.py#L275-L283) |
| Un projet ne prive pas les autres en loopback | Déni de service | [Pas de `auth_peer` en loopback](https://github.com/Cezar277/heimdall/blob/cd96be4e2e16ab7c81738e601c5edf85b811547f/heimdall/vault/ratelimit.py#L97-L103) | [Projet « victim » servi](https://github.com/Cezar277/heimdall/blob/cd96be4e2e16ab7c81738e601c5edf85b811547f/tests/test_vault_app.py#L1690-L1725), backends mémoire et SQLite |
| Garder les anonymes isolés (M-02) | Déni de service | [Clé validée avec son projet](https://github.com/Cezar277/heimdall/blob/cd96be4e2e16ab7c81738e601c5edf85b811547f/heimdall/vault/app.py#L1530-L1533) | [Flood anonyme sans effet](https://github.com/Cezar277/heimdall/blob/cd96be4e2e16ab7c81738e601c5edf85b811547f/tests/test_vault_abuse_runtime.py#L116-L128) |
| Documenter le modèle | — | [Tableau des budgets](https://github.com/Cezar277/heimdall/blob/cd96be4e2e16ab7c81738e601c5edf85b811547f/docs/contracts/vault-api.md#L282-L298) | [Test hors loopback](https://github.com/Cezar277/heimdall/blob/cd96be4e2e16ab7c81738e601c5edf85b811547f/tests/test_vault_ratelimit.py#L205-L215) |

Limites : les budgets clé et projet exigent la clé résolue, donc un rejet
authentifié coûte un HMAC et un parcours d'empreintes. Le middleware refusant
les pairs non loopback, `auth_peer` authentifié n'est vérifié qu'au niveau du
limiteur.

Après une fusion squash, remplacer `<sha-final>` par le SHA du commit
fusionné sur `main`, depuis la racine du dépôt sous Linux ou WSL.
Si la fusion a décalé les lignes, ajuster les ancres avant de lancer les
vérifications et de publier la fiche mise à jour.

```bash
python scripts/repin_samm.py --sha <sha-final> --fiche docs/internal/t286-samm.md
python scripts/repin_samm.py --check --fiche docs/internal/t286-samm.md
```
