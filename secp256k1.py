from math_basics import mod_add, mod_sub, mod_mul, mod_inv, mod_pow
# secp256k1 curve parameters

P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
A = 0
B = 7
Gx = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
Gy = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (Gx, Gy)

def is_on_curve(point):
    if point is None:
        return True
    x, y = point
    left = mod_mul(y, y, P)

    x_squared = mod_mul(x, x, P)
    x_cubed = mod_mul(x_squared, x, P)

    right = mod_add(
        mod_add(x_cubed, mod_mul(A, x, P), P),
        B,
        P
    )  # verifier qu'un point est sur la courbe elliptique secp256k1
    return left == right

def point_neg(point):
    if point is None:
        return None
    x, y = point
    return (x, mod_sub(0, y, P))  #calculer le point négatif d'un point sur la courbe elliptique secp256k1 
  # mod_sub(0, y, P)= −y mod P=(0−y) mod P
  
def point_add(P1, P2): # calculer l'addition de deux points sur la courbe elliptique secp256k1
    if P1 is None:
        return P2
      
    if P2 is None:
        return P1
      
    x1, y1 = P1
    x2, y2 = P2
    
    # Points opposés
    if x1 == x2 and mod_add(y1, y2, P) == 0:
        return None
      
    # Doublement
    if P1 == P2:
        numerator = mod_add(mod_mul(3, mod_mul(x1, x1, P), P), A, P)
        denominator = mod_mul(2, y1, P)
    else:
        # Addition de deux points différents
        numerator = mod_sub(y2, y1, P)
        denominator = mod_sub(x2, x1, P)
        
    lam = mod_mul(numerator, mod_inv(denominator, P), P) # pow(a, -1, P) calculer l'inverse modulaire de a modulo P
    
    x3 = mod_sub(mod_sub(mod_mul(lam, lam, P), x1, P), x2, P)
    y3 = mod_sub(
    mod_mul(lam, mod_sub(x1, x3, P), P),
    y1,
    P
    )
    
    return (x3, y3)  
  
def scalar_mult(k, point): # calculer la multiplication scalaire d'un point sur la courbe elliptique secp256k1
    result = None
    current = point
    
    if k < 0:
     return scalar_mult(-k, point_neg(point))

    while k > 0:
        if k & 1:
            result = point_add(result, current) # si le bit de k est 1, ajouter le point actuel au résultat (k est impair)
        current = point_add(current, current)
        k >>= 1 # décaler le bit de k vers la droite
    return result
  
#print(is_on_curve(G))

#G_opposite = point_neg(G)
#print(G_opposite)
#print(point_add(G, G_opposite))

#G2 = point_add(G, G)
#print(G2)
#print(is_on_curve(G2))