from Crypto.PublicKey import RSA
from cryptography.hazmat.primitives.asymmetric import dsa, ec
key = ec.generate_private_key(ec.SECP384R1())
cipher = DES.new(key, DES.MODE_ECB)
h = hashlib.sha1(data)
