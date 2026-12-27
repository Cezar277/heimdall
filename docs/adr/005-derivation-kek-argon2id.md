# ADR-005 — Dérivation de la KEK avec Argon2id

Statut : proposé. Ticket : #262, sous-ticket de #26 « Clé maîtresse et
chiffrement par enveloppe ». Porteur : C · Relecteur : A · Sprint S1.
Précédents : [ADR-002](002-stack-python.md) (stack, `argon2-cffi` déjà épinglé).

## Contexte

Le Vault Heimdall chiffre les secrets au repos avec AES-256-GCM. Dans le
chiffrement par enveloppe du grand ticket #26, la **KEK** protège les DEK de
chaque secret : sa compromission compromet tout le Vault. Jusqu'ici la KEK
était fournie directement par l'exploitant (`HEIMDALL_VAULT_KEK`, 32 octets
aléatoires encodés base64).

Le ticket #262 demande de fabriquer cette KEK à partir de la **clé maîtresse du
serveur** avec **Argon2id**, afin de ralentir une attaque par force brute hors
ligne si l'attaquant obtient un vérificateur ou devine une phrase de passe.

Contraintes :

- 100 % local, aucune primitive maison, bibliothèques `argon2-cffi` et
  `cryptography` confinées à `heimdall/vault/crypto.py` (invariant 5 / #17) ;
- aucune régression : les blobs déjà chiffrés avec `HEIMDALL_VAULT_KEK` doivent
  rester lisibles ;
- dérivation **une seule fois au démarrage**, jamais à chaque requête ;
- paramètres au moins égaux aux minimums OWASP, documentés et testés.

## Décision

### 1. Argon2id, avec les paramètres suivants

La KEK est dérivée avec `argon2.low_level.hash_secret_raw`, type
`argon2.low_level.Type.ID` (Argon2id), sur la clé maîtresse encodée en UTF-8
(ou fournie en octets bruts) :

| Paramètre | Valeur Heimdall | Minimum OWASP (2024) | Justification |
|---|---:|---:|---|
| Mémoire (`memory_cost`) | 65 536 Kio = **64 Mio** | 19 456 Kio = 19 Mio | Coût mémoire élevé : une attaque GPU/ASIC doit allouer 64 Mio par essai, ce qui réduit fortement le parallélisme utile. |
| Itérations (`time_cost`) | **3** | 2 | Marge au-dessus du minimum, coût mesuré ≈ 90 ms sur la machine de développement. |
| Parallélisme (`parallelism`) | **4** | 1 | Utilise les cœurs disponibles sans multiplier la mémoire totale (Argon2 compte la mémoire globalement). |
| Longueur de sortie (`hash_len`) | **32 octets** | — | Clé AES-256 directement utilisable, sans troncature ni re-dérivation. |
| Sel (`salt`) | **16 octets** publics | ≥ 8 octets | 128 bits : collision de sel négligeable, sel unique par déploiement. |

Ces valeurs sont des **constantes de format** (`ARGON2ID_*` dans
`heimdall/vault/crypto.py`), pas des réglages d'environnement : les changer
change la KEK produite pour un même couple (clé maîtresse, sel), donc rend les
secrets existants illisibles. Toute évolution devra passer par le ticket de
rotation #71 et une procédure de re-chiffrement.

### 2. Le sel est public, persisté à côté de la clé maîtresse

Le sel n'est pas un secret : il est stocké à côté de la clé maîtresse dans la
configuration d'exploitation, via `HEIMDALL_VAULT_KEK_SALT` (16 octets encodés
base64 URL-safe). `HEIMDALL_VAULT_MASTER_KEY` et `HEIMDALL_VAULT_KEK_SALT`
doivent être fournis **ensemble** ; une moitié de paire est refusée au
démarrage (fail-closed). Un sel perdu ou modifié ne permet pas de retrouver la
KEK : les secrets existants deviennent illisibles. Le sel et la clé maîtresse
doivent donc être sauvegardés ensemble, séparément de la base SQLite.

Alternative écartée : un fichier sidecar `vault.db.kdf-salt` créé
automatiquement à côté de la base. Le sel n'étant pas secret, ce fichier
n'apporte aucune confidentialité supplémentaire et ajoute une surface
TOCTOU/permissions (ouverture, symlinks, course entre workers) sans bénéfice
démontrable. La variable d'environnement est explicite, testable et déjà
persistée par l'exploitant comme la clé maîtresse.

### 3. Argon2id plutôt que HKDF : le piège du ticket

Le ticket signale lui-même le piège : si la clé maîtresse est **déjà** 32
octets aléatoires, HKDF-SHA256 suffirait — il n'y a pas d'entropie à étirer.
Argon2id se justifie lorsque la clé maîtresse peut être une **phrase de
passe** : sa mémoire dure et son coût CPU rendent chaque essai hors ligne
beaucoup plus cher, alors que HKDF (rapide et déterministe) ne ralentit pas
une attaque par dictionnaire.

Décision : Heimdall accepte une clé maîtresse sous forme de phrase de passe
(32 octets minimum, soit 256 bits de matériau, depuis l'audit M-11 ; voir aussi
la règle de robustesse, §7) **et** utilise Argon2id dans tous les cas. Ce
choix est défendable à l'oral :

- il couvre le cas faible (phrase de passe) sans exiger de l'exploitant qu'il
  choisisse le bon mode ;
- il ne dégrade pas le cas fort (32 octets aléatoires) : le coût est payé une
  seule fois au démarrage ;
- il garde un seul chemin de code et un seul format de KEK, donc une surface
  d'audit réduite.

Alternatives écartées : HKDF seul (insuffisant pour une phrase de passe),
PBKDF2 (moins mémoire-dur), scrypt (acceptable mais Argon2id est le choix
OWASP recommandé et déjà disponible via `argon2-cffi`).

### 4. Une seule dérivation, au démarrage

`VaultSettings` porte la configuration ; `_resolve_vault_cipher` dérive la KEK
**une seule fois** à la construction de l'application, puis la KEK dérivée est
conservée en mémoire dans `VaultCipher`. Les routes et le store ne rappellent
jamais la KDF. Le test
`tests/test_vault_kek_derivation.py::StartupDerivationTests::test_derivation_happens_once_at_startup_not_per_request`
compte les appels : un `create_app` ⇒ 1 dérivation, puis une requête HTTP ⇒
toujours 1. La KEK n'est jamais écrite dans SQLite (test
`test_sqlite_secret_survives_a_restart_with_the_same_master_key_and_salt` :
recherche des octets de la KEK et de son hexadécimal dans le fichier de base).

### 5. Durée de vie de la clé maîtresse

La clé maîtresse n'est **pas effacée** après la dérivation : `VaultSettings`
et `os.environ` la conservent pendant toute la vie du processus, tandis que
`VaultCipher` ne garde que la KEK dérivée. Aucun log ni `repr` des settings
n'est émis (`repr=False`), `hide_input_in_errors` empêche pydantic de la
réfléter dans un `ValidationError`, et la sérialisation est **structurellement**
sûre : `master_key`, `kek`, `kek_salt` et `api_key_pepper` portent
`Field(exclude=True)`, donc `model_dump()` et `model_dump_json()` ne peuvent
jamais les contenir (test
`test_model_dump_never_contains_master_key_kek_or_pepper`). Le porteur
applicatif `app.state.settings` (`app.py:1607–1609`), seul endroit où les
settings vivent aussi longtemps que l'application, est vérifié de bout en
bout — dump, JSON et `repr` — par
`test_app_state_settings_never_serializes_secrets` : l'interdiction de
sérialiser ou journaliser `app.state.settings` reste en vigueur ET testée.

Ce qui **est** effacé : le tampon normalisé est un `bytearray` **effaçable**,
remis à zéro dans un `finally` (`_zeroize_buffer`) après la KDF, y compris si
elle échoue (tests `test_derivation_zeroizes_normalized_buffer_after_success`
et `test_derivation_zeroizes_buffer_on_kdf_failure`). Sur le chemin
`secret_store` explicite, la KEK comparée au pepper est celle **réellement
portée par le chiffreur du store** (`VaultCipher.key_reuses_pepper`), sans
dérivation supplémentaire.

**Risque résiduel accepté** (revue, statu quo — non effaçable en Python) :
cinq copies survivent au processus et ne sont pas remises à zéro :

1. la copie `bytes` transitoire exigée par `argon2-cffi` (API de la
   librairie), créée au dernier moment et limitée à la durée de l'appel — la
   muter via `ctypes` serait un comportement indéfini sur un objet
   potentiellement partagé, cette mutation est donc exclue ;
2. les copies internes de la librairie Argon2 (matrice de calcul de la KDF) ;
3. `settings.master_key` (`str` immuable) ;
4. l'entrée `HEIMDALL_VAULT_MASTER_KEY` de `os.environ` ;
5. les copies transitoires produites par le décodage base64/hexadécimal de la
   KEK et du pepper lors du contrôle de l'invariant 5 (comparaison en temps
   constant, sans persistance).

Impact : exposition locale à un dump mémoire du processus seulement — aucune
fuite ni journal réseau. Ces éléments ne sont pas présentés comme une
protection supplémentaire : une zeroization complète de la mémoire n'est pas
garantie par Python et n'est pas revendiquée.

### 6. Forme canonique NFC de la clé maîtresse

La clé maîtresse (chemin `str`) est **canonisée NFC** avant l'encodage UTF-8,
à la fois dans `_normalize_master_key` (`crypto.py`) et dans le validateur
`VaultSettings.validate_master_key` (`app.py`). Deux formes Unicode
canoniquement équivalentes — « é » précomposé et « e » + accent combinant,
typiques d'un copier-coller entre OS ou outils — encodent donc en octets
identiques et **dérivent la même KEK**. Sans cette normalisation, la même
phrase de passe ressaisie sous une autre forme rendrait les secrets existants
illisibles (échec de re-démarrage, piège d'une migration #71). C'est cohérent
avec la canonisation NFC des **valeurs** de secrets (décision #62) : la KEK
chiffre des octets NFC ; la matière qui la produit est NFC elle aussi.
Les octets bruts (`bytes`) ne subissent aucune normalisation : ils sont
utilisés tels quels (appellants qui détiennent déjà une clé aléatoire).

### 7. Robustesse de la clé maîtresse (constat V-09, #284)

La longueur et l'entropie de Shannon ne suffisent pas :
`azertyuiopqsdfghjklmwxcvbn123456` compte 32 symboles distincts, mais se devine
en quelques essais. Une clé maîtresse doit remplir toutes ces conditions :

- 32 octets minimum (et au plus `MAX_SERVER_HMAC_KEY_BYTES`) ;
- 8 symboles distincts, aucune période répétitive, entropie de Shannon >= 3
  bits (audit M-11) ;
- au moins **80 bits estimés** (`MIN_MASTER_KEY_ESTIMATED_BITS`). Les suites de
  clavier AZERTY et QWERTY (dans les deux sens), les séquences alphabétiques et
  numériques, les sous-chaînes répétées, une liste de mots très courants
  (français, anglais, noms du produit), les années et les dates complètes ne coûtent que quelques
  bits chacun (6 pour un mot courant de 2 ou 3 lettres, 10 pour un plus long, 15 pour
  une date), y compris avec les substitutions usuelles (`P@ssw0rd`). Un ou
  deux séparateurs répétés entre les mots coûtent 1 bit. Un mot isolé absent de
  la liste mais prononçable coûte au plus 21 bits. Le découpage retenu est le moins
  coûteux. Une phrase construite (au moins deux mots grammaticaux comme « le » ou
  « the », et un mot sur cinq) est plafonnée à 1,5 bit par caractère. Les autres caractères coûtent `log2` de la taille de l'alphabet employé.

Les phrases de passe restent admises : la garde « phrase humaine » de la clé
HMAC serveur n'est pas appliquée. Les clés de `generate_master_key()`,
d'`openssl rand -base64 32` et les phrases de 7 mots tirés au hasard dans une liste
d'au moins 7 776 mots passent le seuil (moins de 0,1 % de refus sur 12 000 tirages). Avec 6 mots,
soit 77,5 bits réels, environ 0,2 % des tirages sont refusés, quand presque tous les
mots sont très courants : en tirer 7.

**Alternative écartée :** `zxcvbn`, plus fin, ajouterait une dépendance et ses
deux locks pour un contrôle exécuté sur une seule valeur.

**Limite acceptée :** l'estimation est une heuristique. Une phrase faite de mots
absents de la liste (citation connue, substitutions `0`/`o`) reste surévaluée ;
seule une clé aléatoire donne une garantie.

**Vault existant :** une clé antérieure qui ne passe plus est refusée au
démarrage du serveur. Les commandes CLI continuent de la lire pour permettre son
remplacement par `heimdall vault rotate-kek`, qui applique la règle à la seule
nouvelle clé ([procédure](../install.md#clé-maîtresse-refusée-au-démarrage-284)).

## Compatibilité et non-régression

- **Mode historique conservé** : `HEIMDALL_VAULT_KEK` (32 octets base64) reste
  accepté et utilisé directement, sans dérivation. Les blobs existants restent
  donc déchiffrables. Ce mode est documenté comme historique ; les nouveaux
  déploiements utilisent la paire maître/sel.
- **Exclusivité** : fournir `HEIMDALL_VAULT_KEK` **et**
  `HEIMDALL_VAULT_MASTER_KEY` est refusé au démarrage. Deux sources de KEK
  concurrentes rendraient le choix implicite et le diagnostic dangereux.
- **Backend SQLite** : aucune KEK éphémère. Il faut soit `HEIMDALL_VAULT_KEK`,
  soit la paire `HEIMDALL_VAULT_MASTER_KEY` + `HEIMDALL_VAULT_KEK_SALT`.
- **Backend mémoire** : conserve son comportement de test (KEK éphémère si
  aucune clé n'est fournie) ; si la paire maître/sel est fournie, la KEK est
  dérivée comme en production.
- **Invariant 5** : la KEK dérivée (brute, base64 URL-safe et standard) est
  comparée en temps constant au pepper d'authentification ; le pepper est
  décodé en base64 (deux alphabets) puis en hexadécimal : un `b64standard`
  (`+/` + padding) ou un `KEK.hex()` qui encode la KEK `b64url` (`-_`) est
  refusé. La clé maîtresse et le pepper restent deux secrets distincts.

## Conséquences

- Le démarrage paie ≈ 90 ms de KDF (mesure locale) : c'est le prix assumé du
  ralentissement des attaques hors ligne. Aucun impact sur le débit des
  requêtes.
- Une sauvegarde doit contenir **clé maîtresse + sel** ; perdre l'un ou l'autre
  rend les secrets illisibles. C'est un risque de disponibilité documenté
  (STRIDE STO-D) et couvert par la procédure de sauvegarde du Vault.
- Les paramètres sont figés dans le code et vérifiés par test : une baisse
  accidentelle serait détectée par la CI.
- Le chiffrement par enveloppe complet (DEK par secret, rotation de la KEK en
  transaction) reste porté par #70 et #71. Cet ADR ne livre que la dérivation
  de la KEK et son branchement au démarrage.

## Preuves

- Implémentation : `heimdall/vault/crypto.py` (`ARGON2ID_*`,
  `derive_kek_from_master_key`, `VaultCipher.from_master_key`),
  `heimdall/vault/app.py` (`VaultSettings.master_key`, `VaultSettings.kek_salt`,
  `_resolve_vault_cipher`).
- Tests : `tests/test_vault_kek_derivation.py` (48 tests), dont le critère
  « Fait quand » (`test_same_master_key_and_same_salt_derive_the_same_kek`),
  l'égalité NFC/NFD (`test_nfc_and_nfd_master_keys_derive_the_same_kek`), le
  verrou « KDF en panne ⇒ démarrage refusé »
  (`test_kdf_failure_is_fail_closed_at_startup`), l'invariant 5 sur la KEK
  réelle du store explicite (`test_explicit_store_rejects_cipher_key_equal_to_pepper`,
  `test_explicit_store_rejects_standard_base64_pepper`,
  `test_explicit_store_rejects_hex_pepper`), le refus du pepper sous l'autre
  alphabet base64 (`test_derived_kek_equal_to_standard_base64_pepper_is_rejected`,
  `test_kek_matches_pepper_detects_standard_base64_alphabet`) et sous
  l'encodage hexadécimal (`test_derived_kek_equal_to_hex_pepper_is_rejected`,
  `test_kek_matches_pepper_detects_hex_encoding`), le store explicite sans
  chiffreur
  (`test_explicit_store_without_cipher_fails_closed`), l'effacement
  best-effort sans mutation d'`bytes`
  (`test_derivation_zeroizes_normalized_buffer_after_success`,
  `test_zeroize_buffer_never_touches_immutable_bytes`), l'exclusion des
  secrets de toute sérialisation des settings
  (`test_model_dump_never_contains_master_key_kek_or_pepper`) et le verrou de
  bout en bout sur `app.state.settings`
  (`test_app_state_settings_never_serializes_secrets`).
- Fiche SAMM : [`docs/internal/t262-samm.md`](../internal/t262-samm.md).
