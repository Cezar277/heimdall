# Scanner par entropie de Shannon — T23

Le scan de fichiers et le moteur des cibles `FileTarget`/`DiffTarget` (donc
`heimdall scan --staged`) détectent les valeurs aléatoires sans signature.
Le calcul suit `H = -Σ p log2(p)`. Les alphabets analysés sont ASCII :
l'entropie par caractère est identique à l'entropie par octet du contrat.

| Paramètre | Défaut | Validation |
| --- | --- | --- |
| `hex_threshold` | 3,0 bits | nombre fini dans ]0 ; 4] |
| `base64_threshold` | 4,5 bits | nombre fini dans ]0 ; 6] |
| `min_length` | 20 caractères | entier dans [16 ; 4096] |
| `short_token_adjustment` | 0,65 bit | nombre fini dans [0 ; 1] |

E-02 (#230) : pour un jeton non hexadécimal de 20 à 22 caractères portant
minuscules, majuscules et chiffres, le seuil base64 effectif est diminué de
`short_token_adjustment` (plancher zéro). Au défaut : 3,85 bits. Cela corrige
le biais des petits échantillons : `log2(20) < 4,5`. Même biais
de 23 à 39 caractères (`log2(24) = 4,58`) : le seuil y est diminué de 0,5 bit si
le jeton mêle les trois classes, porte au moins deux chiffres et n'est pas fait
de mots (moins de 50 % de ses caractères), ce qui écarte `xmlSecKeyDataX509`,
et n'a pas quatre chiffres de suite (`CVE-2021-39182`).
Une suite de 24 à 64 minuscules et chiffres, ni hexadécimale ni faite de mots,
bénéficie de 0,8 bit.

Autre critère, de 20 à 64 caractères : les paires de lettres
(`heimdall/scanner/letter_pairs.py`). Un identifiant est fait de mots, donc de
paires courantes (`er`, `on`, `st`) ; un tirage aléatoire en compte bien moins. Si au
plus 60 % des paires sont courantes, avec au moins deux groupes de chiffres, le
seuil descend de 0,9 bit (3,6 au défaut). Sont écartés : jetons avec `/`, en-têtes
JWT publics, empreintes SRI, remplissages et nombres de quatre chiffres isolés.

Un littéral entier (`"…"`, `` `…` `` ou collé à `=`) de casse mixte avec un chiffre a droit à
un critère plus souple (70 % de paires courantes, seuil abaissé d'un bit) : sa position
exclut déjà les fragments de code. Sur 15 millions de lignes de code et de doc
installées, ce réglage ajoute trois identifiants signalés à tort.

Deux exclusions publiques : un identifiant fait uniquement de mots (75 % de paires
courantes et presque aucun chiffre), et l'empreinte SRI complète d'un champ
`integrity`. L'étiquette `sha384-` ailleurs n'exclut rien.

Critère principal, de 20 à 64 caractères : l'enchaînement des caractères
(`heimdall/scanner/randomness.py`). Chaque paire de voisins a un score, tiré d'une
table figée apprise sur 4 millions de lignes de code et de doc. Un jeton qui contient
un chiffre et dont le score moyen est d'au plus −0,8 (−0,6 pour un littéral entier)
est jugé aléatoire : le seuil descend à 3 bits. Un seuil base64 relevé au-dessus de 4,6
désactive ce critère. Sur 9,5 millions d'autres lignes, il ajoute environ 60 identifiants
à tort, plus les blocs WebAssembly encodés en base64 dans quatre fichiers JavaScript.

Détection mesurée sur 1 500 tirages uniformes par case, sans aucun nom devant :

| Longueur | Lettres mixtes + chiffres | Même jeton en littéral `"…"` | Minuscules + chiffres |
| --- | --- | --- | --- |
| 20 | 96 % | 96 % | 91 % |
| 24 | 98 % | 98 % | 94 % |
| 28 | 99 % | 99 % | 96 % |
| 32 | 99 % | 99 % | 97 % |

À 24 caractères, environ 1,5 % des tirages n'ont aucun chiffre : ils restent
indiscernables d'un identifiant pour ce critère.

Les autres longueurs et l'hexadécimal conservent leurs seuils. La correction peut être désactivée
avec `short_token_adjustment=0` ; un seuil base64 de 6 reste trop élevé
pour ces petits échantillons même avec la correction. Ce filet peut produire
des faux positifs et manquer des jetons ; voir le [corpus E-02](internal/t230-scanner-allowlist.md).

Un seuil est inclusif. Les booléens, NaN et infinis sont refusés. Les valeurs
hexadécimales sont classées avant les valeurs base64/base64url. Dans chaque
jeton lexical borné, les suites hexadécimales maximales sont analysées au
seuil hex, même si un affixe non hexadécimal est collé : `sha256-<hex>`,
`prefix-<hex>`, `x<hex>`, `x_<hex>`, `x+<hex>`, `x/<hex>` et `<hex>-suffix`.
Chaque fragment admissible porte son propre score, son empreinte et sa
position réelle (`token.start + fragment.start`). Plusieurs fragments d'un
même jeton peuvent être signalés ; un signal hex évite un second signal
base64 du même jeton. Il n'y a pas de découpe en fenêtres glissantes.
Tout jeton de plus de 4096 caractères lève `ScanError` avant les regex de
signatures et le calcul Shannon, y compris une longue charge JWT. La lecture
reste bornée à 1 Mio et la deadline est contrôlée à l'intérieur des lignes,
par jeton. Cette limite refuse explicitement le scan au lieu de sauter la valeur.
La collecte lexicale n'effectue qu'un parcours et ne retient que les jetons
assez longs pour être candidats. L'API interne `find_entropy_matches` seule
n'appelle ni les signatures ni Shannon pour une ligne de micro-jetons.
Les deux moteurs utilisent `find_line_matches` : un même résultat de signatures
est partagé entre la déduplication de l'entropie et les Findings regex.
Chaque ligne courante n'est donc analysée qu'une fois par les signatures,
même sans candidat entropie. Chaque fenêtre de deux lignes jointes est
également analysée une fois, puis son résultat est réutilisé pour dédupliquer
l'entropie des deux fragments concernés. La fenêtre est calculée avant la
ligne courante afin d'éviter de signaler le premier fragment comme jeton court.
La déduplication compare des **positions**, jamais des textes (#289) : un
candidat entropie n'est écarté que s'il est inclus dans la valeur d'une
signature au même endroit, ou s'il la contient. Un marqueur allowlisté ailleurs
(`pwd = "dummy"` avant, après, en commentaire ou sur la ligne voisine) ne masque
donc plus un secret. Les positions d'une fenêtre sont ramenées à celles de
chaque ligne. Une même valeur écrite à deux endroits, dont un seul reconnu par
une signature, donne deux Findings de types différents et de même empreinte.
Allowlister la valeur du secret la fait toujours taire partout.
Seule exception : les fenêtres qu'un jeton hors borne produit en mode tolérant
([politique](scanner-tolerance.md)) recopient le même secret. Entre elles, et
avec les seules signatures qu'elles contiennent, le texte est comparé.
Les valeurs brutes de ce cache temporaire
restent internes au scan de la cible et ne sont ni rendues ni journalisées.
Une échéance déjà expirée est refusée avant tout parcours ; elle est
revérifiée après les signatures, y compris sans candidat entropie. Ces
contrôles n'ajoutent pas d'interruption à l'intérieur des regex de signatures
existantes ; les bornes de lecture et de fenêtre restent appliquées.
Les lignes arbitraires ne sont pas concaténées pour augmenter leur entropie.

```python
from heimdall.scanner import EntropyConfig, FileTarget, Scanner, SignatureEngine
from heimdall.scanner.detect import scan

config = EntropyConfig(hex_threshold=3.2, base64_threshold=4.7, min_length=20)
findings = scan(".", entropy_config=config)
engine = Scanner(SignatureEngine(entropy_config=config))
findings = engine.scan(FileTarget("config.py", "contenu à analyser"))
```

Le même paramètre est disponible sur `detect.Scanner` et `find_candidates`.
La CLI utilise ces défauts ; aucun nouveau drapeau CLI n'est introduit.
Un résultat utilise `source="entropy"` et `type="high_entropy_hex"` ou
`"high_entropy_base64"`. Finding v1 conserve exactement ses sept champs et
ne contient jamais la valeur brute : seulement l'empreinte HMAC et le score.
Les signatures gardent la priorité, y compris pour les valeurs multilignes,
afin de ne pas doubler les alertes. Les plafonds Findings et deadlines
existants restent appliqués aux nouveaux candidats.
L'origine vient du champ typé `SignatureMatch.source`, jamais du nom de la
règle : une signature nommée `entropy` reste `source="regex"`. Les deux types
génériques appartiennent à `ALLOWED_SECRET_TYPES`, avec les types fournisseurs.

## Contexte local

`ScanContext` et `context_lines` ont été supprimés après revue : aucun
consommateur de production ne justifiait une nouvelle surface de texte clair.
Le contexte ±5 lignes demandé initialement reste différé jusqu'à son
intégration avec un consommateur et une politique de masquage explicites.
Aucun champ de contexte n'est ajouté au Finding ; sa sérialisation reste
sans valeur brute, vérifiée par `json.dumps(asdict(finding))` dans les tests.

## Faux positifs et limites

Les étiquettes `sha256`, `commit`, `checksum`, `integrity`, les UUID et les
data URI ne constituent jamais une autorisation de taire un candidat.
La recherche de fragments hex est générique : aucun traitement spécial de
`sha512-` n'est requis, et le charset de l'affixe ne force pas le seuil base64
sur un fragment hexadécimal. Les essais locaux de `heimdall scan --ci`
vérifient le code 1 en mode arbre et indexé pour ces affixes, sans valeur
brute dans la sortie. Ces essais n'activent pas la CI GitHub.
Les UUID utilisent le seuil hexadécimal. Seules les valeurs déjà reconnues
par une signature évitent un second signal redondant. Les valeurs publiques
aléatoires peuvent donc produire des faux positifs : l'allowlist explicite
et auditée relève de #24, pas d'une heuristique sur un nom contrôlable.

## Digests publics : WARN sans exclusion silencieuse (#298)

Les syntaxes non ambiguës `image: <ref>@sha256:<64 hex>`,
`FROM <ref>@sha256:<64 hex>`, `--hash=sha256:<64 hex>` et
`uses: <owner>/<repo>@<40 hex>` reçoivent une aide UX supplémentaire : un
`WARN` indique le type probable (`digest Docker @sha256`,
`hash lockfile --hash=sha256` ou `SHA GitHub Actions`), le fichier et la
ligne, puis explique `exact_keywords` et `--config`. Cette classification est
calculée en une passe par ligne et ne modifie **ni le finding, ni
`status="detecte"`, ni le code de sortie `1`**. Elle a lieu après
l'évaluation de l'allowlist : un digest explicitement ignoré produit sa trace
habituelle et aucun WARN.

Le WARN ne contient jamais la valeur candidate et n'affirme pas qu'elle est
publice : Heimdall ne fait aucun appel réseau pour la vérifier. Une vraie
valeur secrète placée derrière `image: …@sha256:…` reste donc bloquée sans
fuite dans les logs. Les labels génériques (`sha256 = …`, `commit = …`,
`checksum = …`) ne reçoivent pas ce WARN spécialisé et restent détectés comme
auparavant ; `test_labels_cannot_hide_unknown_candidates` fige cette
non-régression. Le schéma JSON `heimdall.scan.v1` et les sept champs Finding
sont inchangés : en `--json`/`--ci`, l'aide humaine part sur stderr.

La procédure d'autorisation explicite après revue humaine, avec gabarit
`heimdall.toml` local et configuration externe CI, est dans
[README.md](../README.md). Les aspects CLI sont dans [cli.md](cli.md) et les
exemples GitHub/GitLab dans [ci/README.md](ci/README.md).

Mesure reproductible sur le corpus T21, oracle inchangé (34 cas, dont
18 non-secrets), avec `PYTHONPATH=. python tests/measure_trap.py` :

| Périmètre | VP | FP | FN | Précision | Rappel |
| --- | --- | --- | --- | --- | --- |
| `core` (sans obfuscations) | 10 | 10 | 0 | 0,50 | 1,00 |
| `all` | 14 | 10 | 2 | 0,5833 | 0,875 |

Dix fausses alertes : UUID, SHA-256, commit (bloquants par décision, #298), nom sensible
avec `changeme`, et un fragment de clé reconstruite, dans chaque langage. Le seuil de précision de 90 % de `measure_trap.py`
reste inchangé : cette commande retourne **1**, car ce critère T21 n'est
plus satisfait sans l'allowlist. L'oracle n'est ni modifié ni filtré et le
test de régression vérifie ces comptes exacts ; une suite pytest verte ne
signifie donc pas que le seuil de précision T21 est atteint.
Les deux chaînes encodées sont
repérées par leur entropie sans décodage, et les deux concaténations par leur
plus long fragment. Les deux cas restants sont les reconstructions de variables
Python/JavaScript ; aucun
interpréteur de code ni analyse de flux n'est ajouté. Le rappel global
précédent était de 0,625 (10/16). Ces chiffres portent sur ce corpus, pas
sur tous les dépôts possibles.

**Limite connue mono-ligne :** découper un hex de 64 caractères en blocs de
8 caractères séparés par `-`, un espace, `.` ou `_` donne des fragments
inférieurs à `min_length` (20 par défaut, plancher configurable 16). Si le
jeton complet ne franchit pas non plus le seuil base64, les deux moteurs
rendent `[]`, sans `ScanError`. Le secret reste reconstructible par suppression
des séparateurs : le scanner ne réalise pas cette reconstruction. Ce cas est
figé explicitement dans les tests et appartient à la même famille de limites
que la concaténation/reconstruction de variables. Il n'est pas ajouté à l'oracle
T21 ; ses deux faux négatifs et les métriques ci-dessus restent distincts.

## Corrections demandées dans les commentaires de #23

- Fenêtre multiligne dépassant 4096 octets UTF-8 : `ScanError` statique dans
  les deux moteurs dès qu'une des lignes porte `:` ou `=`, ou un jeton de
  longueur candidate. Ce choix conservateur couvre tous les fournisseurs et
  les fragments dont l'entropie isolée est inférieure à celle du secret entier.
  Sans parseur de langage, une affectation complète dans cette situation
  peut aussi être refusée ; le refus est explicite, jamais une liste vide.
  Arbitrage confidentialité/disponibilité assumé : deux lignes de JSON
  bénin dépassant ensemble 4 Kio, avec `:` mais sans candidat, provoquent
  aussi `ScanError` et le code CLI 2 (arbre et index Git). Les tests figent
  ce cas : un bundle ou un fichier minifié peut bloquer la CI sans secret.
- UTF-8 invalide sans BOM : décodage strict, puis `ScanError` statique ;
  un vrai binaire connu reste exclu par la politique existante. Un faux PNG
  non UTF-8 contenant du texte clair fait échouer la CLI en code 2.

Les tests sont dans `tests/test_scanner_entropy.py`,
`tests/test_scanner_detect.py`, `tests/test_scanner_signatures.py` et
`tests/test_cli_scan.py`. Les preuves module + ligne sont archivées dans
`internal/t23-samm.md`.

Les imports directs valident également `preceding_matches` (tuple de
`SignatureMatch`) et `deadline` (nombre fini, hors booléens). Les deux
fonctions de détection/garde refusent une deadline invalide en `ScanError`
statique, même si les lignes sont vides ; la garde valide aussi ses deux
lignes et sa configuration avant toute recherche.
