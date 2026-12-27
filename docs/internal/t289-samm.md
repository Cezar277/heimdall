# T289 — preuve SAMM de la déduplication par position (V-18)

| Exigence | Menace STRIDE | Mise en œuvre | Vérification |
|---|---|---|---|
| Un marqueur allowlisté ailleurs ne masque aucun secret | Divulgation d'informations | [Comparaison des positions](https://github.com/Cezar277/heimdall/blob/e80b98f508f5f8f12a2f5cdce3995c497776ef34/heimdall/scanner/entropy_detection.py#L90-L120) et [décision par candidat](https://github.com/Cezar277/heimdall/blob/e80b98f508f5f8f12a2f5cdce3995c497776ef34/heimdall/scanner/entropy_detection.py#L237-L239) | [Avant, après, commentaire, ligne voisine](https://github.com/Cezar277/heimdall/blob/e80b98f508f5f8f12a2f5cdce3995c497776ef34/tests/test_scanner_entropy.py#L540-L542) |
| Même garantie pour l'hexadécimal | Divulgation d'informations | [Fragments hex](https://github.com/Cezar277/heimdall/blob/e80b98f508f5f8f12a2f5cdce3995c497776ef34/heimdall/scanner/entropy_detection.py#L177-L178) | [Secret hex conservé](https://github.com/Cezar277/heimdall/blob/e80b98f508f5f8f12a2f5cdce3995c497776ef34/tests/test_scanner_entropy.py#L546-L553) |
| Pas de doublon au même endroit, allowlist explicite respectée | Répudiation | [Bornes de toutes les occurrences](https://github.com/Cezar277/heimdall/blob/e80b98f508f5f8f12a2f5cdce3995c497776ef34/heimdall/scanner/signatures/__init__.py#L190-L215) | [Un seul finding](https://github.com/Cezar277/heimdall/blob/e80b98f508f5f8f12a2f5cdce3995c497776ef34/tests/test_scanner_entropy.py#L567-L571) |
| Secret coupé sur deux lignes signalé une fois | Répudiation | [Changement de repère](https://github.com/Cezar277/heimdall/blob/e80b98f508f5f8f12a2f5cdce3995c497776ef34/heimdall/scanner/signatures/__init__.py#L97-L107) | [Secret coupé](https://github.com/Cezar277/heimdall/blob/e80b98f508f5f8f12a2f5cdce3995c497776ef34/tests/test_scanner_entropy.py#L574-L578) |
| Fenêtres recopiées d'un jeton hors borne | Répudiation | [Suites de fenêtres](https://github.com/Cezar277/heimdall/blob/e80b98f508f5f8f12a2f5cdce3995c497776ef34/heimdall/scanner/entropy_detection.py#L128-L157) | [Secret signalé une fois](https://github.com/Cezar277/heimdall/blob/e80b98f508f5f8f12a2f5cdce3995c497776ef34/tests/test_scanner_entropy.py#L589-L598) |
| Coût borné sur une ligne dense | Déni de service | [Recherche en O(log n)](https://github.com/Cezar277/heimdall/blob/e80b98f508f5f8f12a2f5cdce3995c497776ef34/heimdall/scanner/entropy_detection.py#L112-L120) | [Ligne de 6000 marqueurs](https://github.com/Cezar277/heimdall/blob/e80b98f508f5f8f12a2f5cdce3995c497776ef34/tests/test_scanner_entropy.py#L581-L585) |

Limites : une même valeur écrite à deux endroits d'une ligne, dont un seul
reconnu par une signature, donne deux findings. Une signature allowlistée
**au même endroit** qu'un candidat entropie continue de l'écarter.

Après une fusion squash, remplacer `<sha-final>` par le SHA du commit
fusionné sur `main`, depuis la racine du dépôt sous Linux ou WSL.
Si la fusion a décalé les lignes, ajuster les ancres avant de lancer les
vérifications et de publier la fiche mise à jour.

```bash
python scripts/repin_samm.py --sha <sha-final> --fiche docs/internal/t289-samm.md
python scripts/repin_samm.py --check --fiche docs/internal/t289-samm.md
```
