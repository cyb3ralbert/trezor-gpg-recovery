#!/usr/bin/env python3
"""Reconstruct a Trezor-backed GPG identity's fingerprint purely from its
BIP39 seed phrase — no hardware required.

trezor-agent's GPG identity derivation is fully deterministic: given the
same (seed, passphrase, user_id, curve, creation-time) inputs, the exact
same key — same fingerprint — comes out every time. `trezor-gpg init`
defaults creation-time to epoch 0, so for a default-configured identity you
only need the seed phrase and the user_id string to reproduce it.

This is a RECOVERY DRILL tool: run it while you still have the device, to
prove your recorded parameters (time, user_id, curve) actually reconstruct
the fingerprint you expect. That's the thing worth verifying before you
need it — not after.

Run air-gapped. This holds the raw private key in process memory for the
duration of the run.
"""
import argparse
import functools
import getpass
import sys

from libagent import formats
from libagent.gpg import export_public_key

from seed_device import SeedDevice


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("user_id", help='e.g. "Name <email>" — must match exactly '
                         "what was passed to trezor-gpg init")
    parser.add_argument("--time", type=int, default=0,
                         help="creation timestamp used at init (default: 0, "
                         "trezor-gpg's own default)")
    parser.add_argument("--curve", default=formats.CURVE_NIST256,
                         help="curve used at init (default: nist256p1)")
    parser.add_argument("--expect-fingerprint",
                         help="if given, exit non-zero on mismatch instead of just printing")
    args = parser.parse_args()

    words = getpass.getpass("BIP39 mnemonic (hidden): ").strip()
    passphrase = getpass.getpass("BIP39 passphrase (empty if none): ")

    device_type = functools.partial(SeedDevice, words, passphrase)
    ns = argparse.Namespace(user_id=args.user_id, ecdsa_curve=args.curve,
                            time=args.time, subkey=False)
    fingerprints, armored_pubkey = export_public_key(device_type, ns)

    print(f"primary key fingerprint:   {fingerprints[0]}")
    print(f"encryption subkey fingerprint: {fingerprints[1]}")
    print()
    print(armored_pubkey)

    if args.expect_fingerprint:
        want = args.expect_fingerprint.lower().replace(" ", "")
        got = fingerprints[0].lower()
        if got != want:
            print(f"MISMATCH: expected {want}, got {got}", file=sys.stderr)
            sys.exit(1)
        print("fingerprint matches expected value.", file=sys.stderr)


if __name__ == "__main__":
    main()
