"""Software 'device' backend for libagent, deriving keys from a BIP39 seed
via SLIP-0010 (nist256p1) instead of talking to real Trezor hardware.

Plugging this into libagent's existing gpg CLI machinery (client.Client,
gpg.run_init, gpg.encode, ...) reconstructs byte-identical GPG key packets
to what a real Trezor produced — same fingerprint, same everything — because
it reuses all of libagent's own packet-building code, only the source of the
private key changes.

DISASTER RECOVERY ONLY. This holds the raw private key in process memory.
Run air-gapped, wipe the mnemonic from your terminal history/scrollback, and
never run this on a machine you don't fully trust.
"""
import hashlib
import logging

import ecdsa

from libagent import formats
from libagent.device import interface
from mnemonic import Mnemonic

from slip0010 import Node

log = logging.getLogger(__name__)


def mnemonic_to_seed(words: str, passphrase: str = "") -> bytes:
    m = Mnemonic("english")
    if not m.check(words):
        raise ValueError("invalid BIP39 mnemonic (bad checksum or wordlist)")
    return Mnemonic.to_seed(words, passphrase=passphrase)


def _verify_support(identity):
    if identity.curve_name not in {formats.CURVE_NIST256}:
        raise NotImplementedError(
            f"SeedDevice only supports nist256p1, got {identity.curve_name}")


class SeedDevice(interface.Device):
    """Recovers a Trezor-equivalent GPG identity purely from a BIP39 seed."""

    def __init__(self, words: str, passphrase: str = ""):
        super().__init__()
        self._seed = mnemonic_to_seed(words, passphrase)

    @classmethod
    def package_name(cls):
        return "seed-recovery-device"

    def connect(self):
        log.warning("SeedDevice: deriving keys in software from the seed you "
                    "provided. For disaster recovery only.")
        return self

    def close(self):
        pass

    def _node_for(self, identity, ecdh):
        _verify_support(identity)
        path = identity.get_bip32_address(ecdh=ecdh)
        return Node.master(self._seed).derive_path(path)

    def pubkey(self, identity, ecdh=False):
        node = self._node_for(identity, ecdh)
        vk = node.signing_key().get_verifying_key()
        data = vk.to_string()
        x, y = data[:32], data[32:]
        prefix = bytes([2 + (y[-1] & 1)])
        pubkey = prefix + x
        return formats.decompress_pubkey(pubkey=pubkey, curve_name=identity.curve_name)

    def sign(self, identity, blob):
        node = self._node_for(identity, ecdh=False)
        sk = node.signing_key()
        if identity.identity_dict.get("proto") in {"ssh"}:
            digest = hashlib.sha256(blob).digest()
        else:
            digest = blob
        return sk.sign_digest_deterministic(digest=digest, hashfunc=hashlib.sha256)

    def ecdh(self, identity, pubkey):
        node = self._node_for(identity, ecdh=True)
        assert pubkey[:1] == b"\x04"
        peer = ecdsa.VerifyingKey.from_string(
            pubkey[1:], curve=ecdsa.NIST256p, hashfunc=hashlib.sha256)
        secexp = node.private_key
        shared = ecdsa.VerifyingKey.from_public_point(
            point=(peer.pubkey.point * secexp),
            curve=ecdsa.NIST256p, hashfunc=hashlib.sha256)
        return b"\x04" + shared.to_string()  # uncompressed point, matches trezor.py's session_key
