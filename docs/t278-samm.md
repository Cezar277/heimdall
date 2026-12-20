# T278 — preuve SAMM du scan différentiel d'historique V-01

| Exigence | Menace STRIDE | Mise en œuvre | Vérification |
|---|---|---|---|
| Détecter un secret retiré avant `HEAD` | Divulgation d'informations | [Parcours de la plage de commits](https://github.com/Cezar277/heimdall/blob/61a57298efbf0cb2307903d9af20267e73117b1e/heimdall/cli/scan.py#L884) et [comparaison au premier parent](https://github.com/Cezar277/heimdall/blob/61a57298efbf0cb2307903d9af20267e73117b1e/heimdall/mcp/gitdiff.py#L866) | [Ligne ou fichier supprimé après le commit](https://github.com/Cezar277/heimdall/blob/61a57298efbf0cb2307903d9af20267e73117b1e/tests/test_cli_scan_diff.py#L207) et [branche et commit de fusion](https://github.com/Cezar277/heimdall/blob/61a57298efbf0cb2307903d9af20267e73117b1e/tests/test_cli_scan_diff.py#L232) |
| Limiter les lectures de contenu sans étendre les exceptions de chemin | Déni de service et divulgation d'informations | [Sélection et déduplication des blobs](https://github.com/Cezar277/heimdall/blob/61a57298efbf0cb2307903d9af20267e73117b1e/heimdall/cli/scan.py#L955) | [Une lecture par SHA en CI](https://github.com/Cezar277/heimdall/blob/61a57298efbf0cb2307903d9af20267e73117b1e/tests/test_cli_scan_diff.py#L265) et [portée de l'allowlist externe](https://github.com/Cezar277/heimdall/blob/61a57298efbf0cb2307903d9af20267e73117b1e/tests/test_cli_scan_diff.py#L287) |
| Refuser un historique incomplet ou hors budget | Divulgation d'informations | [Énumération bornée](https://github.com/Cezar277/heimdall/blob/61a57298efbf0cb2307903d9af20267e73117b1e/heimdall/mcp/gitdiff.py#L823) et [refus des clones superficiels](https://github.com/Cezar277/heimdall/blob/61a57298efbf0cb2307903d9af20267e73117b1e/heimdall/mcp/gitdiff.py#L861) | [Clone superficiel](https://github.com/Cezar277/heimdall/blob/61a57298efbf0cb2307903d9af20267e73117b1e/tests/test_cli_scan_diff.py#L510), [plafonds de parcours](https://github.com/Cezar277/heimdall/blob/61a57298efbf0cb2307903d9af20267e73117b1e/tests/test_cli_scan_diff.py#L605), [blob hors taille](https://github.com/Cezar277/heimdall/blob/61a57298efbf0cb2307903d9af20267e73117b1e/tests/test_cli_scan_diff.py#L618) |

Après une fusion squash, remplacer `<sha-final>` par le SHA du commit
fusionné sur `main`, depuis la racine du dépôt sous Linux ou WSL.
Ajuster les ancres si les lignes ont changé pendant la fusion.

```bash
python scripts/repin_samm.py --sha <sha-final> --fiche docs/t278-samm.md
python scripts/repin_samm.py --check --fiche docs/t278-samm.md
```
