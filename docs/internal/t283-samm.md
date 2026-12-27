# T283 — preuve SAMM des limites locales (V-03, I-02, C-01)

| Exigence | Menace STRIDE | Mise en œuvre | Vérification |
|---|---|---|---|
| V-03 — annoncer la limite mono-UID du mode local | Divulgation d'informations | [Avertissement](https://github.com/Cezar277/heimdall/blob/de53c3a9a0a5e5f7dc93c3e552f5ca5dd1905dcf/heimdall/cli/vault_setup.py#L423), [affichage en mode local seul](https://github.com/Cezar277/heimdall/blob/de53c3a9a0a5e5f7dc93c3e552f5ca5dd1905dcf/heimdall/cli/vault_setup.py#L468) et [portée dans le docstring](https://github.com/Cezar277/heimdall/blob/de53c3a9a0a5e5f7dc93c3e552f5ca5dd1905dcf/heimdall/cli/vault_setup.py#L20) | [Présent en local](https://github.com/Cezar277/heimdall/blob/de53c3a9a0a5e5f7dc93c3e552f5ca5dd1905dcf/tests/test_user_friendly.py#L307) et [absent en mode Docker](https://github.com/Cezar277/heimdall/blob/de53c3a9a0a5e5f7dc93c3e552f5ca5dd1905dcf/tests/test_user_friendly.py#L363) |
| V-03 — tracer le risque résiduel accepté | Divulgation d'informations | [Registre des risques](https://github.com/Cezar277/heimdall/blob/de53c3a9a0a5e5f7dc93c3e552f5ca5dd1905dcf/docs/security/risks.md#L133) | [Comparaison local / Docker](https://github.com/Cezar277/heimdall/blob/de53c3a9a0a5e5f7dc93c3e552f5ca5dd1905dcf/docs/install.md#L508) |
| I-02 et C-01 — clôture sans changement de code | Divulgation d'informations et élévation de privilège | [Décision I-02](https://github.com/Cezar277/heimdall/blob/de53c3a9a0a5e5f7dc93c3e552f5ca5dd1905dcf/docs/security/risks.md#L150) et [décision C-01](https://github.com/Cezar277/heimdall/blob/de53c3a9a0a5e5f7dc93c3e552f5ca5dd1905dcf/docs/security/risks.md#L159) | [Rappel dans le guide](https://github.com/Cezar277/heimdall/blob/de53c3a9a0a5e5f7dc93c3e552f5ca5dd1905dcf/docs/install.md#L523) |

Limite : V-03 n'est pas corrigé techniquement, il est annoncé et accepté. Le
mode Docker protège `vault.db`, pas le `.env` possédé par le compte hôte.

Après une fusion squash, remplacer `<sha-final>` par le SHA du commit
fusionné sur `main`, depuis la racine du dépôt sous Linux ou WSL.
Si la fusion a décalé les lignes, ajuster les ancres avant de lancer les
vérifications et de publier la fiche mise à jour.

```bash
python scripts/repin_samm.py --sha <sha-final> --fiche docs/internal/t283-samm.md
python scripts/repin_samm.py --check --fiche docs/internal/t283-samm.md
```
