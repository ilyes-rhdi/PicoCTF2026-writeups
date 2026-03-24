# Silent Stream Write-up

## Objectif
Reconstituer le fichier original à partir d’un PCAP. Le script fourni (`encrypt.py`) encode chaque octet par une addition modulo 256 avec une clé fixe.

## Analyse rapide des scripts
### `encrypt.py`
La fonction d’encodage est :
```
encoded = (b + key) % 256
```
La clé par défaut est `42`.

### Décodage attendu
L’opération est symétrique avec la soustraction :
```
decoded = (b - key) % 256
```
C’est exactement ce que fait `decrypt.py`.

## Étapes de résolution
### 1) Extraire le flux TCP depuis le PCAP
Le fichier `packets.pcap` contient un flux TCP avec la donnée encodée.
Le script `x.py` reconstruit les segments TCP via `seq` puis écrit le flux dans `flag.enc`.

Commande :
```
python3 x.py packets.pcap -o flag.enc
```

### 2) Décoder les octets
On applique la transformation inverse (soustraction de 42 modulo 256).

Commande :
```
python3 decrypt.py -i flag.enc -o flag_decoded.jpg -k 42
```

## Résultat
Le fichier décodé est un **JPEG** (pas un texte). C’est l’image du flag :
```
flag_decoded.jpg
```
Ouvre l’image pour lire le flag.

## Script tout-en-un
Un solveur complet est fourni :
```
python3 solve.py
```
Il :
- extrait le flux TCP,
- écrit `flag.enc`,
- décode en `flag_decoded.jpg`.

## Fichiers utiles
- `packets.pcap` : capture réseau
- `x.py` : extraction du flux TCP
- `decrypt.py` : décodage des octets
- `solve.py` : pipeline complet

## Notes
- Si tu lances `decrypt.py` sans arguments, le script cherche `flag.enc` dans le même dossier.
- Le flux reconstitué fait 9111 octets dans ce PCAP.
## flag 
` picoCTF{tr4ck_th3_tr4ff1c_8d66583c}` 
