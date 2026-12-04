"""Try CryptoRot on this file: every function below has a finding."""
import hashlib as h
import hmac
from Crypto.Cipher import AES
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

ALGO = "md" + "5"
API_KEY = "k3Jx9fQ2mZ7pLw4Tn8Bv"


def store_password(pw):
    return h.new(ALGO, pw.encode()).hexdigest()     # MD5 password hash, built from 2 strings


def seal(data):
    return AES.new(API_KEY[:16].encode(), AES.MODE_ECB).encrypt(data)   # hardcoded key, ECB


def tag(key, msg):
    return hmac.new(key, msg, h.sha1).digest()      # HMAC-SHA-1


def new_key():
    return rsa.generate_private_key(65537, 2048)    # RSA, quantum-vulnerable


def sign(pem, msg):
    key = serialization.load_pem_private_key(pem, None)
    return key.sign(msg, padding.PKCS1v15(), hashes.SHA256())   # RSA key in use


def sign_ec(key, msg):
    return key.sign(msg, ec.ECDSA(hashes.SHA256()))  # ECDSA
