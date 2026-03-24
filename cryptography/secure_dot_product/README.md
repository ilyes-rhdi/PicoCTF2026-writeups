# Secure Dot Product — Write-up (PicoCTF 2026)

## Énoncé
Le service affiche un `IV` et un `Ciphertext` (AES-CBC) chiffrés avec une clé aléatoire de 32 octets. Ensuite, il propose un oracle de produit scalaire :
- la clé AES est vue comme un vecteur `K = [k0, k1, ..., k31]` (chaque `ki` est un octet `0..255`) ;
- si on soumet un vecteur “fiable” `V`, le service renvoie `⟨V, K⟩ = Σ vi * ki` (avec un `zip`, donc limité aux 32 premières composantes) ;
- pour “authentifier” le vecteur, le serveur demande un hash `SHA-512(salt || payload)` où `salt` est secret (256 octets).

Sources : `remote.py` (serveur) et `solve.py` (exploit).

## Bug #1 — MAC naïf vulnérable à l’extension de longueur
Le serveur calcule :
```
hash = sha512(salt || vector_encoding)
```
où `salt` est un préfixe secret. C’est un *secret-prefix MAC* basé sur un hash Merkle–Damgård : à partir de `H(salt || m)` (donné par le serveur sur des vecteurs “trusted”), on peut calculer `H(salt || m || glue_padding || suffix)` sans connaître `salt`.

Le solveur réimplémente la compression SHA-512 + le padding pour faire cette extension de longueur (`sha512_extend()`).

## Bug #2 — incohérence parsing vs hashing (injection de bytes “invisibles”)
Chemin serveur (simplifié) :
- `vector_input = input(...).encode().decode('unicode_escape')` : les séquences `\\xNN` deviennent des octets arbitraires dans la chaîne.
- Le hash est calculé sur **la chaîne brute** (entre `[` et `]`), encodée en `latin-1`.
- Le parsing de la liste, lui, “sanitize” en gardant uniquement `0123456789,[]` (donc supprime espaces, `-`, et surtout tous les octets du padding SHA).

Conséquence : on peut insérer la *glue padding* SHA-512 (plein d’octets non imprimables) au milieu de la représentation du vecteur. Elle influence le hash, mais disparaît au parsing, ce qui permet :
- de passer la vérification de hash (grâce à l’extension de longueur) ;
- de faire interpréter au serveur une liste “propre” et contrôlée (après sanitization).

## Construction d’un vecteur forgé
Le serveur donne 5 paires “trusted” `(vec, digest)` où :
- `digest = sha512(salt || str(vec)[1:-1])` (en pratique, hash de l’intérieur des crochets).

On forge ensuite une entrée utilisateur :
```
"[" + ( str(vec)[1:-1] || glue_padding || append ) + "]"
```
et on envoie comme hash la valeur étendue correspondante.

`solve.py` échappe les octets non imprimables en `\\xNN` pour traverser `unicode_escape` (`to_transport()`), puis vérifie localement que le parsing “à la manière du serveur” fonctionne (`parse_like_server()`).

## Récupération de la clé AES
Soit `k = len(V_base)` la taille (après parsing) du vecteur trusted le plus court.

1) **Récupérer les octets `k..31` (directement)**
On interroge d’abord le produit scalaire sur `V_base` seul : `dp0 = ⟨V_base, K⟩`.

Puis on forge des vecteurs qui *appendent* `,0,0,...,1` de façon à placer un `1` exactement sur l’indice voulu :
- la différence `dp - dp0` isole alors `k[i]` (les anciennes composantes ne changent pas).

2) **Récupérer les `k` premiers octets**
Les 5 vecteurs trusted donnent 5 équations :
```
⟨Vj, K⟩ = Σ_{i<k} vj[i]*k[i] + Σ_{i>=k} vj[i]*k[i]
```
Le suffixe `i>=k` est connu (étape 1), donc on obtient un petit système sur `k` inconnues.

`solve.py` brute-force ce préfixe pour `k ≤ 3` (`solve_prefix()`), puis teste chaque candidat en déchiffrant l’AES-CBC (unpadding + recherche de `picoCTF{`).

3) **Pourquoi il y a des retries**
Les 5 vecteurs trusted (et donc `k`) sont regénérés aléatoirement à chaque connexion. Le solveur se reconnecte jusqu’à tomber sur un vecteur trusted court (`k <= 3`) ; sinon, le brute-force du préfixe exploserait (256^k).

## Reproduire
Pré-requis (Python 3) :
```bash
python3 -m pip install pwntools pycryptodomex
```

Exécution :
```bash
python3 solve.py
```

Si tout se passe bien, le script affiche la clé candidate qui déchiffre correctement et imprime le flag.
