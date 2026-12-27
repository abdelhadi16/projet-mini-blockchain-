import secrets

from secp256k1 import N, G, scalar_mult, point_add 
from math_basics import mod_inv, mod_mul, mod_add
from math_utils import sha256
from secp256k1 import is_on_curve

# signature ECDSA
def generate_private_key():
    return secrets.randbelow(N - 1) + 1 #generer une clé privée aléatoire dans l'intervalle [1, N-1] en utilisant la fonction randbelow de la bibliothèque secrets

def generate_public_key(private_key):
    return scalar_mult(private_key, G)
  
def generate_keypair():
    private_key = generate_private_key()
    public_key = generate_public_key(private_key) # generer la clé publique à partir de la clé privée en utilisant la multiplication scalaire sur le point générateur G

    return private_key, public_key 
  
def generate_nonce():
    return secrets.randbelow(N - 1) + 1 #generer un nonce aléatoire k dans l'intervalle [1, N-1]
  
def hash_message(message):
    hash_value = sha256(message) # message=hello devient egale a 32 octect parceque le hachage SHA-256 produit une sortie de 32 octets (256 bits) pour n'importe quelle entrée.
    z = int.from_bytes(hash_value, byteorder="big") #le hachage est convertit en un entier en multipliant chaque octet par 256 puissance sa position dans le tableau d'octets, en utilisant l'ordre des octets "big-endian" (le premier octet est le plus significatif) donc de 0 a 31.
    return z  # convertir le hachage en un entier z 
  
def calculate_r(k):
    R = scalar_mult(k, G)
    if R is None:
        return 0

    r = R[0] % N # R[0] est la coordonnée x du point R, et N est l'ordre du groupe de points sur la courbe elliptique secp256k1. La valeur r est calculée en prenant le reste de la division de R[0] par N.
    return r # 1 ere partie de la signature ECDSA,r=Rx mod N, calculer le paramètre r de la signature en multipliant le nonce k par le point générateur G et en prenant la coordonnée x du point résultant modulo N.

def calculate_s(k, z, r, private_key):
    k_inv = mod_inv(k, N)

    temp = mod_mul(r, private_key, N)
    temp = mod_add(z, temp, N)

    s = mod_mul(k_inv, temp, N)

    return s # 2 eme partie de la signature ECDSA, s=k^(-1)*(z+r*d) mod N, calculer le paramètre s de la signature en utilisant l'inverse modulaire de k, le hachage du message z, la valeur r et la clé privée.

def sign_message(message, private_key):
    z = hash_message(message)

    while True:
        k = generate_nonce()

        r = calculate_r(k)
        if r == 0:
            continue # permet de revenir au début de la boucle pour générer un nouveau nonce et refaire les calculs.

        s = calculate_s(k, z, r, private_key)
        if s == 0:
            continue
         #si r=0 ou s=0 la signature est invalide, donc on recommence le processus de génération du nonce et de calcul des paramètres r et s jusqu'à obtenir une signature valide.
        return (r, s)

#Verfication de la signature ECDSA
def verify_signature(message, signature, public_key):
    if not isinstance(signature, tuple) or len(signature) != 2:
     return False # si la signature n'est pas un tuple de longueur 2, la signature est invalide et la fonction retourne False.git status

    r, s = signature
    r, s = signature
    
    if not (1 <= r < N and 1 <= s < N):
     return False # si r ou s ne sont pas dans l'intervalle [1, N-1], la signature est invalide et la fonction retourne False.
    
    if public_key is None or not is_on_curve(public_key):
      return False # si la clé publique est None ou n'est pas sur la courbe elliptique secp256k1, la signature est invalide et la fonction retourne False.
    
    w = mod_inv(s, N)
    z = hash_message(message)
    u1 = mod_mul(z, w, N)
    u2 = mod_mul(r, w, N)
    P1 = scalar_mult(u1, G)
    P2 = scalar_mult(u2, public_key)
    X = point_add(P1, P2)
    if X is None:
     return False
    return X[0] % N == r
    
    
    
private_key, public_key = generate_keypair()
message= b"Hello" #b"Hello" est une chaîne de caractères en bytes, qui est le format attendu pour le hachage et la signature.
signature = sign_message(message, private_key)
verify=verify_signature(message, signature, public_key)
wrong_message = b"Hello World"
result2 = verify_signature(wrong_message, signature, public_key) #on a changer le message et laisser la meme signature que de l'ancien message pour verifier que la signature est invalide pour un message différent.
print("Private key:", private_key)
print("Public key:", public_key)
print("Message:", message)
print("Signature:", signature)
print("Verification:", verify)
print("Verification with wrong message:", result2)

wrong_signature = (signature[0], signature[1] + 1) #modifier la signature en changeant la valeur de s en ajoutant 1 a la valeur de s
result3 = verify_signature(message, wrong_signature, public_key)
print("Verification avec une signature modifiée:", result3)

print("test r=0", verify_signature(message, (0,signature[1]), public_key))