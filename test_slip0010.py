"""Cross-check slip0010.py against the official SLIP-0010 nist256p1 test vector."""
from slip0010 import Node

SEED = bytes.fromhex("000102030405060708090a0b0c0d0e0f")

VECTORS = {
    (): {
        "private_key": "612091aaa12e22dd2abef664f8a01a82cae99ad7441b7ef8110424915c268bc2",
        "chain_code": "beeb672fe4621673f722f38529c07392fecaa61015c80c34f29ce8b41b3cb6ea",
    },
    (0x80000000,): {
        "private_key": "6939694369114c67917a182c59ddb8cafc3004e63ca5d3b84403ba8613debc0c",
        "chain_code": "3460cea53e6a6bb5fb391eeef3237ffd8724bf0a40e94943c98b83825342ee11",
    },
}


def test_master_and_child():
    master = Node.master(SEED)
    v = VECTORS[()]
    assert f"{master.private_key:064x}" == v["private_key"]
    assert master.chain_code.hex() == v["chain_code"]

    child = master.derive_hardened(0x80000000)
    v = VECTORS[(0x80000000,)]
    assert f"{child.private_key:064x}" == v["private_key"]
    assert child.chain_code.hex() == v["chain_code"]


if __name__ == "__main__":
    test_master_and_child()
    print("SLIP-0010 nist256p1 test vector: OK")
