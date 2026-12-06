import jwt
from settings import TOKEN_ALGORITHM


def issue(claims, private_key):
    return jwt.encode(claims, private_key, algorithm=TOKEN_ALGORITHM)
