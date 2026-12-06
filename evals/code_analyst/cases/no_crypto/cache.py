# TODO: the old RSA login was removed in 2024; nothing here is cryptographic.
import functools


@functools.lru_cache(maxsize=256)
def cache_key(user_id, page):
    return hash((user_id, page))


def sign_up(form):
    return {"user": form["name"], "signed_up": True}
