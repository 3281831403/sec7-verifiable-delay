"""Public contract tests for the hash-chain verifiable delay."""

from __future__ import annotations

import pytest

from vdelay import (
    compute_chain,
    compute_delay,
    decode_receipt,
    encode_receipt,
    make_seed,
    open_delay,
    prove_delay,
    verify_chain,
    verify_delay,
)

SEED_ALPHA = bytes.fromhex(
    "407ced06b247ec56b14f312ac0999a19e4780d52b7e594703597b9f275f44b4a"
)
OUT_FIVE = bytes.fromhex(
    "d33812cb349437f9fe3770cf473cd279769e7c366e4d32f737dcf309ac0ffbc9"
)
ROOT_FIVE = bytes.fromhex(
    "68704fb99acfbe05d9eb7af21844e2c72adc8cc59cf641ed22ac8fbaa1a5aeef"
)
ENCODED = (
    "vdelay/1 steps=8 interval=2 index=4 "
    "digest=2793131aa12b9f560ce23abd5a52b50531065f1bf71e2bdde2f8d4e4663630b1 "
    "root=68704fb99acfbe05d9eb7af21844e2c72adc8cc59cf641ed22ac8fbaa1a5aeef "
    "path=38c4328dbaf86bf3f4a9badf51d982249f8dee466189d505785432fa0887e7ce,"
    "4366bcd401403b512247a382d73058bcfd38a6b778594daf3284000edc6f8d72,"
    "2921d1997ea7932361cf67a862e8b0224060b039d5411b315a0711efe80f97a0"
)


def test_public_seed_and_chain_answers() -> None:
    assert make_seed("alpha") == SEED_ALPHA
    assert compute_chain(SEED_ALPHA, 5) == OUT_FIVE
    assert compute_chain(SEED_ALPHA, 1) != OUT_FIVE


def test_public_chain_verification_is_strict() -> None:
    assert verify_chain(SEED_ALPHA, 5, OUT_FIVE) is True
    assert verify_chain(SEED_ALPHA, 5, bytes(32)) is False
    with pytest.raises(ValueError):
        verify_chain(SEED_ALPHA, 5, OUT_FIVE[:16])
    with pytest.raises(ValueError):
        verify_chain(SEED_ALPHA, 5, OUT_FIVE + b"\x00")
    with pytest.raises(ValueError):
        verify_chain(SEED_ALPHA[:31], 5, OUT_FIVE)


def test_public_checkpoint_receipt() -> None:
    state = open_delay(SEED_ALPHA, 8, 2)
    state = compute_delay(state)
    assert state["root"] == ROOT_FIVE
    assert [index for index, _digest in state["checkpoints"]] == [0, 2, 4, 6, 8]
    state = prove_delay(state, 4)
    assert state["receipt"]["digest"] == state["checkpoints"][2][1]
    assert state["receipt"]["root"] == ROOT_FIVE
    verified = verify_delay(state)
    assert verified["phase"] == "verified"


def test_public_stage_order_and_rejection_rollback() -> None:
    with pytest.raises(ValueError):
        open_delay(SEED_ALPHA, 8, 3)
    state = open_delay(SEED_ALPHA, 8, 2)
    with pytest.raises(ValueError):
        prove_delay(state, 4)
    state = compute_delay(state)
    with pytest.raises(ValueError):
        prove_delay(state, 3)
    proven = prove_delay(state, 4)
    tampered = dict(proven["receipt"])
    tampered["root"] = bytes(32)
    with pytest.raises(ValueError):
        verify_delay(proven, tampered)
    assert proven["phase"] == "proven"
    assert verify_delay(proven)["phase"] == "verified"


def test_public_receipt_text_is_canonical() -> None:
    state = open_delay(SEED_ALPHA, 8, 2)
    state = compute_delay(state)
    state = prove_delay(state, 4)
    assert encode_receipt(state["receipt"]) == ENCODED
    decoded = decode_receipt(ENCODED)
    assert decoded["index"] == 4
    assert decoded["digest"] == state["receipt"]["digest"]
    assert decoded["root"] == ROOT_FIVE
    assert len(decoded["path"]) == 3
    with pytest.raises(ValueError):
        decode_receipt(ENCODED.replace("steps=8", "steps=08"))