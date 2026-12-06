from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec


def sign_payload(private_key, payload):
    return private_key.sign(payload, ec.ECDSA(hashes.SHA256()))


def new_signing_key():
    return ec.generate_private_key(ec.SECP384R1())
