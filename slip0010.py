"""SLIP-0010 hardened key derivation for nist256p1 (secp256r1), as used by
Trezor firmware (and by extension trezor-agent's GPG identity derivation).

Reference: https://github.com/satoshilabs/slips/blob/master/slip-0010.md
Only hardened derivation is implemented — that's all trezor-agent's GPG
identity scheme (SLIP-0013) ever uses.
"""
import hashlib
import hmac

import ecdsa

CURVE = ecdsa.NIST256p
ORDER = CURVE.order
SEED_KEY = b"Nist256p1 seed"


class Node:
    def __init__(self, private_key: int, chain_code: bytes):
        self.private_key = private_key
        self.chain_code = chain_code

    @classmethod
    def master(cls, seed: bytes) -> "Node":
        digest = hmac.new(SEED_KEY, seed, hashlib.sha512).digest()
        il, ir = digest[:32], digest[32:]
        return cls(private_key=int.from_bytes(il, "big"), chain_code=ir)

    def derive_hardened(self, index: int) -> "Node":
        if not (index & 0x80000000):
            raise ValueError("nist256p1 (SLIP-0010) only supports hardened derivation")
        data = b"\x00" + self.private_key.to_bytes(32, "big") + index.to_bytes(4, "big")
        digest = hmac.new(self.chain_code, data, hashlib.sha512).digest()
        il, ir = digest[:32], digest[32:]
        child_key = (int.from_bytes(il, "big") + self.private_key) % ORDER
        return Node(private_key=child_key, chain_code=ir)

    def derive_path(self, path: list) -> "Node":
        node = self
        for index in path:
            node = node.derive_hardened(index)
        return node

    def signing_key(self) -> ecdsa.SigningKey:
        return ecdsa.SigningKey.from_secret_exponent(
            self.private_key, curve=CURVE, hashfunc=hashlib.sha256)
