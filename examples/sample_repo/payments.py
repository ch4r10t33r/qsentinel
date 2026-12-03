"""Deliberately mixed cryptography, used by the example engagement and the tests."""

import hashlib

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.ciphers import algorithms


def new_signing_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def sign(key, payload):
    return key.sign(payload, ec.ECDSA(hashes.SHA256()))


def legacy_checksum(payload):
    return hashlib.md5(payload).hexdigest()


def cipher(key):
    return algorithms.AES(key)


# TODO: move session setup from ec.ECDH( to a hybrid ML-KEM exchange
