import random
import hashlib
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import padding
import sys



# Définition de la courbe elliptique : Y² = X³ + 35X + 3 (mod 101)
def est_sur_courbe(x, y, p=101):
    return (y * y) % p == (pow(x, 3, p) + 35 * x + 3) % p


# Addition de deux points sur la courbe elliptique
def addition_points(P, Q, p=101):
    x1, y1 = P
    x2, y2 = Q

    if (x1 is None and y1 is None):
        return Q
    if (x2 is None and y2 is None):
        return P

    # Cas P + (-P) = O (point à l'infini)
    if x1 == x2 and (y1 != y2 or (y1 == 0 and y2 == 0)):
        return (None, None)

    # Cas P + P (doublage)
    if x1 == x2 and y1 == y2:
        m = (3 * x1 * x1 + 35) * pow(2 * y1, -1, p) % p
    # Cas P + Q (addition normale)
    else:
        m = (y2 - y1) * pow(x2 - x1, -1, p) % p

    x3 = (m * m - x1 - x2) % p
    y3 = (m * (x1 - x3) - y1) % p

    return (x3, y3)

def multiplication_scalaire(k, P, p=101):
    Q = (None, None)  # Point à l'infini
    for _ in range(k):
        Q = addition_points(Q, P, p)
    return Q


# generation de clefs privée et publique:

P = (2, 9)

# mes clefs :
k = random.randint(1, 1000)
print(f"private_key = {k}")
Q = multiplication_scalaire(k, P)
print(f"public_key = {Q}")


# clefs Cibles:
k1 = random.randint(1, 1000)
print(f"private_key = {k1}")
Q1 = multiplication_scalaire(k1, P)
print(f"public_key = {Q1}")
# calcul secret partagé
S1 = multiplication_scalaire(k, Q1)  # S1 = k * Q1
S2 = multiplication_scalaire(k1, Q)  # S2 = k1 * Q

# Conversion des points en bytes pour le hash
def point_to_bytes(point):
    if point == (None, None):
        return b'\x00'  # Représentation du point à l'infini
    x, y = point
    return x.to_bytes(32, 'big') + y.to_bytes(32, 'big')  # 32 octets pour x et y

# Hash des secrets partagés
S1_bytes = point_to_bytes(S1)
S2_bytes = point_to_bytes(S2)
secret_partage = hashlib.sha256(S1_bytes + S2_bytes).digest()  # Concaténation puis hash

print(f"Secret partagé (32 octets) : {secret_partage.hex()}")


texte_en_clair = "tralala tsoin tsoin"
iv = secret_partage[:16] # 16 premiers chars dans IV
key = secret_partage[-16:] # Le reste comme clé
padder = padding.PKCS7(128).padder()
padded_data = padder.update(texte_en_clair.encode('utf-8'))
padded_data += padder.finalize()
cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
encryptor = cipher.encryptor()
ciphertext = encryptor.update(padded_data) + encryptor.finalize()
print(f"Le texte chiffré est {ciphertext}")