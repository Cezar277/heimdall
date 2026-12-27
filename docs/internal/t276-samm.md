# T276 — preuve SAMM du filtrage MCP V-04 et V-15

| Exigence | Menace STRIDE | Mise en œuvre | Vérification |
|---|---|---|---|
| [#276](https://github.com/Cezar277/heimdall/issues/276) — exclure les chemins de credentials | Divulgation d'informations | [Politique de chemin commune](https://github.com/Cezar277/heimdall/blob/f73c3a4f1fa26fdfbe9decddd7b61f4606e9e59b/heimdall/mcp/server.py#L549) | [Chemins interdits, sauvegardes et casse](https://github.com/Cezar277/heimdall/blob/f73c3a4f1fa26fdfbe9decddd7b61f4606e9e59b/tests/test_mcp_paths.py#L26) |
| [#276](https://github.com/Cezar277/heimdall/issues/276) — refuser la lecture d'une clé privée sous un nom ordinaire | Divulgation d'une clé privée au LLM | [Contrôle du fichier borné avant la sélection de l'extrait](https://github.com/Cezar277/heimdall/blob/f73c3a4f1fa26fdfbe9decddd7b61f4606e9e59b/heimdall/mcp/server.py#L599) | [En-têtes hors fenêtre et formes de clés privées](https://github.com/Cezar277/heimdall/blob/f73c3a4f1fa26fdfbe9decddd7b61f4606e9e59b/tests/test_mcp_sanitize_file.py#L326) |
| [#276](https://github.com/Cezar277/heimdall/issues/276) — signaler les fichiers indexés interdits sans leur contenu | Divulgation d'informations | [Omission avant masquage et sérialisation](https://github.com/Cezar277/heimdall/blob/f73c3a4f1fa26fdfbe9decddd7b61f4606e9e59b/heimdall/mcp/server.py#L676) | [Diff réel de fichiers suivis](https://github.com/Cezar277/heimdall/blob/f73c3a4f1fa26fdfbe9decddd7b61f4606e9e59b/tests/test_mcp_read_diff.py#L90) et [lignes omises avant masquage](https://github.com/Cezar277/heimdall/blob/f73c3a4f1fa26fdfbe9decddd7b61f4606e9e59b/tests/test_mcp_hardening.py#L232) |
| [#276](https://github.com/Cezar277/heimdall/issues/276) — reconnaître les labels PEM privés ponctués | Divulgation d'une clé privée au LLM | [Détection commune des balises PEM](https://github.com/Cezar277/heimdall/blob/f73c3a4f1fa26fdfbe9decddd7b61f4606e9e59b/heimdall/mcp/masking.py#L874) | [Masquage des lignes courtes dans le diff indexé](https://github.com/Cezar277/heimdall/blob/f73c3a4f1fa26fdfbe9decddd7b61f4606e9e59b/tests/test_mcp_read_diff.py#L123) |

## Re-pin après une fusion squash

Depuis la racine du dépôt sous Linux (ou WSL), remplacer `<sha-final>` par
le SHA complet du commit issu de la fusion sur `main`.

```bash
python scripts/repin_samm.py --sha <sha-final> --fiche docs/internal/t276-samm.md
python scripts/repin_samm.py --check --fiche docs/internal/t276-samm.md
```

Le script conserve les ancres de ligne. Si le squash les a décalées, les
ajuster, puis lancer `pytest tests/security/test_samm_permalinks.py -k t276`
avant de publier la fiche mise à jour.
