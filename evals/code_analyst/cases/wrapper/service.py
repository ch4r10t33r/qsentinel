from crypto_util import sign_payload


def receipt(key, order):
    return sign_payload(key, order.encode())
