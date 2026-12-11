from __future__ import annotations

from src.mac.hmac import HMAC
from src.hash.sha256 import SHA256


def _hmac_sha256(key: bytes, msg: bytes) -> bytes:
    return HMAC(key, SHA256).compute(msg)


def pbkdf2_hmac_sha256(
    password: bytes | str,
    salt: bytes | str,
    iterations: int,
    dklen: int,
) -> bytes:
    """
    PBKDF2-HMAC-SHA256 по RFC 2898.

    DK = T1 || T2 || ... || Tdklen
    Ti = F(P, S, c, i)
    F(P, S, c, i) = U1 XOR U2 XOR ... XOR Uc
    U1 = PRF(P, S || INT_32_BE(i))
    Uj = PRF(P, Uj-1)
    """
    if isinstance(password, str):
        password = password.encode("utf-8")
    if isinstance(salt, str):
        salt = salt.encode("utf-8")
    elif isinstance(password, bytearray):
        password = bytes(password)
    if iterations < 1:
        raise ValueError("iterations must be >= 1")
    if dklen < 1:
        raise ValueError("dklen must be >= 1")

    hlen = 32  # SHA-256 output
    blocks_needed = (dklen + hlen - 1) // hlen
    derived = bytearray()

    for i in range(1, blocks_needed + 1):
        # U1 = HMAC(P, S || INT_32_BE(i))
        u = _hmac_sha256(password, salt + i.to_bytes(4, "big"))
        block = bytearray(u)

        # U2..Uc
        for _ in range(2, iterations + 1):
            u = _hmac_sha256(password, u)
            for j in range(hlen):
                block[j] ^= u[j]

        derived.extend(block)

    return bytes(derived[:dklen])