# T284 — preuve SAMM de la robustesse de la clé maîtresse (V-09)

| Exigence | Menace STRIDE | Mise en œuvre | Vérification |
|---|---|---|---|
| Refuser une clé maîtresse prévisible (80 bits estimés) | Divulgation d'informations | [Estimation](https://github.com/Cezar277/heimdall/blob/2e09dd700fcfafffc1d2b392e560394166e4f40e/heimdall/vault/crypto.py#L927-L987) et [refus sans écho de la clé](https://github.com/Cezar277/heimdall/blob/2e09dd700fcfafffc1d2b392e560394166e4f40e/heimdall/vault/crypto.py#L1029-L1035) | [Clés faibles rejetées, clés aléatoires et phrases acceptées](https://github.com/Cezar277/heimdall/blob/2e09dd700fcfafffc1d2b392e560394166e4f40e/tests/test_vault_kek_derivation.py#L197-L251) |
| Ne pas bloquer la migration d'un Vault existant | Déni de service | [Seule la nouvelle clé est soumise à la règle en rotation](https://github.com/Cezar277/heimdall/blob/2e09dd700fcfafffc1d2b392e560394166e4f40e/heimdall/cli/vault_keys.py#L583-L594) | [Rotation depuis une clé faible](https://github.com/Cezar277/heimdall/blob/2e09dd700fcfafffc1d2b392e560394166e4f40e/tests/test_vault_kek_rotation.py#L1194-L1226) |
| Aligner la documentation sur 32 octets | — | [ADR-005 §7](https://github.com/Cezar277/heimdall/blob/2e09dd700fcfafffc1d2b392e560394166e4f40e/docs/adr/005-derivation-kek-argon2id.md#L163-L193) | [Procédure de migration](https://github.com/Cezar277/heimdall/blob/2e09dd700fcfafffc1d2b392e560394166e4f40e/docs/install.md#L447-L464) |

Limites : l'estimation est une heuristique, une phrase faite de mots absents de
la liste reste surévaluée. La procédure de migration n'a pas été essayée sur une
installation Docker.

Après une fusion squash, remplacer `<sha-final>` par le SHA du commit
fusionné sur `main`, depuis la racine du dépôt sous Linux ou WSL.
Si la fusion a décalé les lignes, ajuster les ancres avant de lancer les
vérifications et de publier la fiche mise à jour.

```bash
python scripts/repin_samm.py --sha <sha-final> --fiche docs/internal/t284-samm.md
python scripts/repin_samm.py --check --fiche docs/internal/t284-samm.md
```
