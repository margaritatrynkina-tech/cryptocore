from __future__ import annotations

from src.mac.hmac import HMAC
from src.hash.sha256 import SHA256


def _hmac_sha256(key: bytes, msg: bytes) -> bytes:
    return HMAC(key, SHA256).compute(msg)


def derive_key(master_key: bytes, context: str, length: int = 32) -> bytes:
    """
    Иерархия ключей: детерминированное получение ключа из master_key
    по строковому контексту.

    T_i = HMAC(master_key, context || INT_32_BE(counter))
    """
    if isinstance(context, str):
        context = context.encode("utf-8")
    if length < 1:
        raise ValueError("length must be >= 1")

    derived = bytearray()
    counter = 1
    while len(derived) < length:
        block = _hmac_sha256(master_key, context + counter.to_bytes(4, "big"))
        derived.extend(block)
        counter += 1
    return bytes(derived[:length])