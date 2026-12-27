# T285 — preuve SAMM de la confiance TLS du client Vault (V-11)

| Exigence | Menace STRIDE | Mise en œuvre | Vérification |
|---|---|---|---|
| Approuver la seule CA du Vault | Usurpation et divulgation d'informations | [Contexte limité à la CA fournie](https://github.com/Cezar277/heimdall/blob/f6f2d546bb0e4d5a94a6ded21fbeddef6cb55974/heimdall/vault/client.py#L876-L888) | [Une seule racine chargée](https://github.com/Cezar277/heimdall/blob/f6f2d546bb0e4d5a94a6ded21fbeddef6cb55974/tests/test_vault_tls.py#L159-L166) |
| Sans CA, ne rien approuver | Usurpation et divulgation d'informations | [Aucun repli sur le magasin système](https://github.com/Cezar277/heimdall/blob/f6f2d546bb0e4d5a94a6ded21fbeddef6cb55974/heimdall/vault/client.py#L917-L919) et [message actionnable](https://github.com/Cezar277/heimdall/blob/f6f2d546bb0e4d5a94a6ded21fbeddef6cb55974/heimdall/vault/client.py#L1009-L1014) | [Serveur approuvé par le système refusé](https://github.com/Cezar277/heimdall/blob/f6f2d546bb0e4d5a94a6ded21fbeddef6cb55974/tests/test_vault_tls.py#L168-L185) |
| Documenter le comportement | — | [Guide CLI](https://github.com/Cezar277/heimdall/blob/f6f2d546bb0e4d5a94a6ded21fbeddef6cb55974/docs/cli.md#L508-L524) | [Guide d’installation](https://github.com/Cezar277/heimdall/blob/f6f2d546bb0e4d5a94a6ded21fbeddef6cb55974/docs/install.md#L516-L519) |

Limite : l'épinglage SPKI, optionnel dans le ticket, n'est pas ajouté.

Après une fusion squash, remplacer `<sha-final>` par le SHA du commit
fusionné sur `main`, depuis la racine du dépôt sous Linux ou WSL.
Si la fusion a décalé les lignes, ajuster les ancres avant de lancer les
vérifications et de publier la fiche mise à jour.

```bash
python scripts/repin_samm.py --sha <sha-final> --fiche docs/internal/t285-samm.md
python scripts/repin_samm.py --check --fiche docs/internal/t285-samm.md
```
