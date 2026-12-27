# Modèle de menace utilisateur — Heimdall

Ce document résume de façon honnête et concrète **ce que Heimdall protège**,
**ce qu'il ne protège pas**, et **quoi faire si un secret a fuité**.

Pour l'analyse technique complète (DFD, STRIDE, exigences tracées), voir
[`docs/security/README.md`](security/README.md).

## Ce que Heimdall protège

- **Fuites accidentelles avant commit** : le hook `pre-commit` (`heimdall init`)
  analyse les blobs indexés (`--staged`, y compris `git commit -a` et
  `git commit <fichier>`) et bloque les secrets connus ou à forte entropie.
- **Revue CI déterministe** : `heimdall scan --ci --diff origin/main` bloque
  les secrets ajoutés dans n'importe quel commit de la plage `REF..HEAD`, même
  s'ils ont été supprimés dans un commit suivant.
- **Zero egress réseau à l'exécution** : le scanner, la CLI, le serveur MCP et
  le modèle Ollama local n'envoient aucun code ni secret sur Internet.
- **Masquage avant envoi au LLM local** : le serveur MCP réutilise les règles
  du scanner pour masquer les valeurs avant sérialisation vers Ollama.
- **Stockage chiffré au repos (Vault)** : chiffrement AES-256-GCM par enveloppe
  (DEK par secret, KEK dérivée par Argon2id), permissions POSIX `0600`/`0700`,
  authentification par clé API hachée (HMAC-SHA256 + pepper), expiration et
  portées (`read` / `write` / `read_write`).

## Ce que Heimdall ne protège pas

- **Contournement volontaire du hook (`git commit --no-verify`)** : un hook
  client est toujours contournable. Seule la CI serveur (`heimdall scan --ci`)
  constitue une barrière opposable.
- **Historique Git déjà poussé** : le hook et `scan --staged` ne relisent pas
  les commits passés. Utilisez `heimdall deep-scan --ci` pour auditer
  l'historique complet.
- **Secrets inconnus ou atypiques** : aucun scanner déterministe ne garantit
  100 % de rappel sur des mots de passe arbitraires sans indice contextuel.
- **Processus locaux sous le même UID** : en mode local (sans compte dédié ni
  conteneur), un programme exécuté par votre utilisateur peut lire
  `~/.config/heimdall/server/server.env`, `vault.db` ou `/proc/<pid>/environ`
  pendant `heimdall run`.
- **Perte de `server.env`** : perdre le fichier de configuration serveur (clé
  maîtresse, sel, pepper, clés HMAC) rend **tous les secrets chiffrés
  définitivement illisibles**. Sauvegardez `server.env` séparément de
  `heimdall vault backup`.

## Que faire si un secret a fuité ?

> **Supprimer le secret du code ou de l'historique Git NE SUFFIT JAMAIS.**
> Considérez tout secret committé ou poussé comme **compromis**.

1. **Révoquer et régénérer immédiatement** le secret chez le fournisseur
   (AWS, GitHub, OpenAI, Anthropic, Stripe, SendGrid, PyPI, base de données…).
2. **Vérifier les journaux d'accès** du fournisseur pour détecter tout usage
   non autorisé entre le moment de la fuite et la révocation.
3. **Remplacer le secret dans l'environnement** (`.env` local ou Vault) — pas
   en dur dans le code.
4. **Retirer le secret du dépôt** (nouveau commit, ou réécriture d'historique
   coordonnée avec l'équipe si nécessaire) et relancer `heimdall deep-scan --ci`.
5. **Si la clé API du Vault a fuité** : `heimdall vault key revoke <key_id>`,
   puis émettre une nouvelle clé à portée minimale (`--scope read --expires-in 30d`).

## Revue externe et signalement

Un audit interne reste un premier pas : les retours et relectures externes
indépendantes sont les bienvenus. Pour signaler une vulnérabilité en privé,
consultez [`SECURITY.md`](../SECURITY.md).
