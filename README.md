# trezor-gpg-recovery

`trezor-agent`'s GPG identity derivation is fully deterministic. Given the
same (BIP39 seed, passphrase, `user_id`, curve, creation-time), the exact
same GPG key — same fingerprint — comes out every time. `trezor-gpg init`
defaults creation-time to `0` (epoch), so for a default-configured identity
you only need the seed phrase and the `user_id` string to reproduce it —
**without the Trezor**.

This is a **recovery drill** tool, not a daily-use decrypt agent: it
reconstructs the public identity (and proves the private key derivation is
correct, by self-signing) purely in software, so you can verify — while you
still have the device — that your recorded parameters actually reproduce
the fingerprint you expect.

Answers [romanz/trezor-agent#335](https://github.com/romanz/trezor-agent/issues/335)
("GPG key recovery without a Trezor device") by reusing `libagent`'s own
packet-building code (`export_public_key`) with a software `Device`
backend (`seed_device.py`) instead of real hardware — the output is
byte-identical to what the real device produces, verified against the
official [SLIP-0010](https://github.com/satoshilabs/slips/blob/master/slip-0010.md)
nist256p1 test vector and cross-checked with `gpg --list-packets`.

## Why not just recover on the fly for decryption?

For the common case — Trezor lost/broken but you still have the seed
backup — the simplest recovery path needs no software here at all: restore
the seed onto any Trezor (standard recovery flow) and re-run
`trezor-gpg init "Name <email>" --time <original-time>`. Determinism means
you get the identical hardware-backed identity back.

This tool exists for the harder case: verifying your recovery parameters
are correct *before* you need them, or reconstructing the identity when no
Trezor hardware is available at all. It deliberately stops at
"reconstruct + verify the public identity," not "run a software gpg-agent
that decrypts on demand" — materializing the raw private key for routine
decryption is exactly the risk model git-crypt+Trezor is meant to avoid.
Building that safely is a separate, larger piece of work, not bundled here.

## Setup

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

## Usage

```bash
python3 recover.py "Name <email>" --time 0 --expect-fingerprint <fingerprint-you-recorded>
```

Prompts (hidden input) for the BIP39 mnemonic and passphrase. Prints the
reconstructed fingerprints and armored public key; exits non-zero if
`--expect-fingerprint` doesn't match.

**Run air-gapped.** The mnemonic and derived private key exist in process
memory for the duration of the run.

## Verify the implementation yourself

```bash
python3 test_slip0010.py   # cross-checks against the official SLIP-0010 test vector
```

## Notes

- Only `nist256p1` is supported (what `trezor-gpg init` uses by default).
- `--time` defaults to `0`, matching `trezor-gpg init`'s own default — most
  identities set up without an explicit `--time` flag use this.
- `user_id` must match byte-for-byte what was originally passed to
  `trezor-gpg init` (it's part of the derivation input).
