# Secure Password Database — Write-up

## Résumé
Le binaire stocke le mot de passe puis l’affiche sous forme d’octets. Un bug de type “heartbleed-like” permet de lire au‑delà de la longueur déclarée et de récupérer un secret en mémoire. Ce secret est ensuite hashé (djb2 64‑bits) et comparé avec une valeur entrée par l’utilisateur. L’exploit consiste à provoquer la fuite, extraire le secret, calculer le hash, puis l’envoyer.

## Analyse
- Le programme demande un mot de passe puis sa longueur.  
- Il affiche “Your successfully stored password:” suivi d’une suite d’entiers signés, ce qui inclut des octets hors du mot de passe si la longueur déclarée est plus grande que la taille réelle.  
- En choisissant un mot de passe court et une longueur plus grande (ex. `A` et `80`), on lit un secret en mémoire.  
- Le binaire calcule un hash djb2 64‑bits de ce secret et demande “Enter your hash to access your account!”.  
- Il suffit donc de reconstruire les octets du secret, appliquer djb2, puis envoyer la valeur.

## Exploit
1. Se connecter au service.  
2. Envoyer un mot de passe court (`A`).  
3. Déclarer une longueur plus grande (`80`).  
4. Lire la ligne d’octets, extraire la zone du secret (offset fixe).  
5. Calculer djb2 64‑bits.  
6. Envoyer le hash.

## Code (solve.py)
Le solver lit la ligne d’octets, récupère `nums[60:72]`, calcule djb2 64‑bits et l’envoie. Il affiche ensuite le flag.

## Flag
`picoCTF{d0nt_trust_us3rs}`
