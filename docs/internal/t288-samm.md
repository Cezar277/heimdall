# T288 — preuve SAMM du littéral déplacé par `fix` (V-10)

| Exigence | Menace STRIDE | Mise en œuvre | Vérification |
|---|---|---|---|
| Ne déplacer que le littéral qui porte le secret | Divulgation d'informations | [Correspondance entre guillemets](https://github.com/Cezar277/heimdall/blob/5ab1fb57ed0d67a62feb69d8e949390e4a84ca22/heimdall/cli/fix.py#L176-L200) et [refus annoncé](https://github.com/Cezar277/heimdall/blob/5ab1fb57ed0d67a62feb69d8e949390e4a84ca22/heimdall/cli/fix.py#L366-L370) | [Secret en commentaire refusé](https://github.com/Cezar277/heimdall/blob/5ab1fb57ed0d67a62feb69d8e949390e4a84ca22/tests/test_review_seams_regressions.py#L621-L630) |
| Conserver les remédiations légitimes (URL, Bearer, AWS) | Déni de service | [Règles du scanner rejouées](https://github.com/Cezar277/heimdall/blob/5ab1fb57ed0d67a62feb69d8e949390e4a84ca22/heimdall/cli/fix.py#L192-L199) | [Littéraux composites déplacés](https://github.com/Cezar277/heimdall/blob/5ab1fb57ed0d67a62feb69d8e949390e4a84ca22/tests/test_review_seams_regressions.py#L642-L648) |
| Plusieurs secrets sur une ligne | Divulgation d'informations | [Raison de refus](https://github.com/Cezar277/heimdall/blob/5ab1fb57ed0d67a62feb69d8e949390e4a84ca22/heimdall/remediation/templates.py#L312-L320) | [Bon littéral déplacé, commentaire signalé](https://github.com/Cezar277/heimdall/blob/5ab1fb57ed0d67a62feb69d8e949390e4a84ca22/tests/test_review_seams_regressions.py#L651-L656) |
| Documenter le comportement | — | [Guide de remédiation](https://github.com/Cezar277/heimdall/blob/5ab1fb57ed0d67a62feb69d8e949390e4a84ca22/docs/remediation-env.md#L186-L191) | — |

Limite : un secret contenu dans un littéral plus long est déplacé avec tout le
littéral, comme auparavant.

Après une fusion squash, remplacer `<sha-final>` par le SHA du commit
fusionné sur `main`, depuis la racine du dépôt sous Linux ou WSL.
Si la fusion a décalé les lignes, ajuster les ancres avant de lancer les
vérifications et de publier la fiche mise à jour.

```bash
python scripts/repin_samm.py --sha <sha-final> --fiche docs/internal/t288-samm.md
python scripts/repin_samm.py --check --fiche docs/internal/t288-samm.md
```
