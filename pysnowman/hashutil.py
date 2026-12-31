from __future__ import annotations

import base64
import hashlib


def murmur3_32(data: bytes, seed: int = 0) -> int:
    c1 = 0xCC9E2D51
    c2 = 0x1B873593
    hash_ = seed & 0xFFFFFFFF
    length = len(data)
    nblocks = length // 4

    for i in range(nblocks):
        k = int.from_bytes(data[i * 4 : i * 4 + 4], "little")
        k = (k * c1) & 0xFFFFFFFF
        k = ((k << 15) | (k >> 17)) & 0xFFFFFFFF
        k = (k * c2) & 0xFFFFFFFF
        hash_ ^= k
        hash_ = ((hash_ << 13) | (hash_ >> 19)) & 0xFFFFFFFF
        hash_ = (hash_ * 5 + 0xE6546B64) & 0xFFFFFFFF

    tail = data[nblocks * 4 :]
    k = 0
    if len(tail) == 3:
        k ^= tail[2] << 16
        k ^= tail[1] << 8
        k ^= tail[0]
    elif len(tail) == 2:
        k ^= tail[1] << 8
        k ^= tail[0]
    elif len(tail) == 1:
        k ^= tail[0]
    if tail:
        k = (k * c1) & 0xFFFFFFFF
        k = ((k << 15) | (k >> 17)) & 0xFFFFFFFF
        k = (k * c2) & 0xFFFFFFFF
        hash_ ^= k

    hash_ ^= length
    hash_ ^= hash_ >> 16
    hash_ = (hash_ * 0x85EBCA6B) & 0xFFFFFFFF
    hash_ ^= hash_ >> 13
    hash_ = (hash_ * 0xC2B2AE35) & 0xFFFFFFFF
    hash_ ^= hash_ >> 16
    if hash_ >= 0x80000000:
        return hash_ - 0x100000000
    return hash_


def shodan_favicon_hash(data: bytes) -> int:
    encoded = base64.b64encode(data).decode("ascii")
    wrapped = "\n".join(encoded[i : i + 76] for i in range(0, len(encoded), 76)) + "\n"
    return murmur3_32(wrapped.encode("ascii"), 0)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()
