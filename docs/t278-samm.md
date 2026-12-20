# T278 — preuve SAMM du scan différentiel d'historique V-01

| Exigence | Menace STRIDE | Mise en œuvre | Vérification |
|---|---|---|---|
| Détecter un secret retiré avant `HEAD` et exclure les blobs hérités de la cible | Divulgation d'informations | [Parcours de la plage](https://github.com/Cezar277/heimdall/blob/8b3690d1f3b4b343cfd0e801c64f6d41707cec40/heimdall/cli/scan.py#L898) et [Comparaison aux parents](https://github.com/Cezar277/heimdall/blob/8b3690d1f3b4b343cfd0e801c64f6d41707cec40/heimdall/cli/scan.py#L969) | [Secret retiré](https://github.com/Cezar277/heimdall/blob/8b3690d1f3b4b343cfd0e801c64f6d41707cec40/tests/test_cli_scan_diff.py#L207), [branche et commit de fusion](https://github.com/Cezar277/heimdall/blob/8b3690d1f3b4b343cfd0e801c64f6d41707cec40/tests/test_cli_scan_diff.py#L232) et [fusion de la cible](https://github.com/Cezar277/heimdall/blob/8b3690d1f3b4b343cfd0e801c64f6d41707cec40/tests/test_cli_scan_diff.py#L253) |
| Limiter les lectures et conserver les chemins des findings | Déni de service et divulgation d'informations | [Regroupement par blob et restitution par chemin](https://github.com/Cezar277/heimdall/blob/8b3690d1f3b4b343cfd0e801c64f6d41707cec40/heimdall/cli/scan.py#L729) | [Une lecture par SHA en CI](https://github.com/Cezar277/heimdall/blob/8b3690d1f3b4b343cfd0e801c64f6d41707cec40/tests/test_cli_scan_diff.py#L281), [copie et renommage](https://github.com/Cezar277/heimdall/blob/8b3690d1f3b4b343cfd0e801c64f6d41707cec40/tests/test_cli_scan_diff.py#L328) et [portée de l'allowlist externe](https://github.com/Cezar277/heimdall/blob/8b3690d1f3b4b343cfd0e801c64f6d41707cec40/tests/test_cli_scan_diff.py#L303) |
| Refuser un historique incomplet ou hors budget | Divulgation d'informations | [Énumération bornée](https://github.com/Cezar277/heimdall/blob/8b3690d1f3b4b343cfd0e801c64f6d41707cec40/heimdall/mcp/gitdiff.py#L823) et [refus des clones superficiels](https://github.com/Cezar277/heimdall/blob/8b3690d1f3b4b343cfd0e801c64f6d41707cec40/heimdall/mcp/gitdiff.py#L859) | [Clone superficiel](https://github.com/Cezar277/heimdall/blob/8b3690d1f3b4b343cfd0e801c64f6d41707cec40/tests/test_cli_scan_diff.py#L565), [borne 1 000/1 001 commits](https://github.com/Cezar277/heimdall/blob/8b3690d1f3b4b343cfd0e801c64f6d41707cec40/tests/test_cli_scan_diff.py#L673) et [exclusions de contenu](https://github.com/Cezar277/heimdall/blob/8b3690d1f3b4b343cfd0e801c64f6d41707cec40/tests/test_cli_scan_diff.py#L708) |

Après une fusion squash, remplacer `<sha-final>` par le SHA du commit
fusionné sur `main`, depuis la racine du dépôt sous Linux ou WSL.
Si la fusion a décalé les lignes, ajuster les ancres avant de lancer les
vérifications et de publier la fiche mise à jour.

```bash
python scripts/repin_samm.py --sha <sha-final> --fiche docs/t278-samm.md
python scripts/repin_samm.py --check --fiche docs/t278-samm.md
pytest tests/security/test_samm_permalinks.py -k t278
```
