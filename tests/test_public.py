"""Public contract tests for the Wesolowski VDF."""

from __future__ import annotations

import pytest

from vdfverify import (
    challenge,
    decode_proof,
    encode_proof,
    evaluate,
    evaluate_vdf,
    open_vdf,
    prove,
    prove_vdf,
    verify,
    verify_vdf,
)

MODULUS = 4951760113330492579380299801
Y_256 = 0xD093D3208ABB629A56680BD
Y_64 = 0x89C5518BA8E5289133B9857
PI_256 = 0xFCC6AED8B83DBE0CD3AC74F
CHALLENGE_256 = 0x8D5BDDDD53D35415
ENCODED = (
    "vdf1 N=ffffffd9ffff5ae80018819 x=5 t=256 "
    "y=d093d3208abb629a56680bd pi=fcc6aed8b83dbe0cd3ac74f"
)


def test_public_evaluation_answers() -> None:
    assert evaluate(5, 256) == Y_256
    assert evaluate(5, 64) == Y_64
    assert evaluate(5, 256) != evaluate(5, 255)
    assert evaluate(5, 1) == 25
    with pytest.raises(ValueError):
        evaluate(1, 10)
    with pytest.raises(ValueError):
        evaluate(MODULUS, 10)


def test_public_proof_and_verification() -> None:
    proof = prove(5, 256)
    assert proof["y"] == Y_256
    assert proof["pi"] == PI_256
    assert challenge(5, proof["y"], 256) == CHALLENGE_256
    assert verify(5, 256, Y_256, proof) is True
    wrong_y = dict(proof)
    wrong_y["y"] = Y_256 ^ 1
    assert verify(5, 256, Y_256 ^ 1, wrong_y) is False
    with pytest.raises(ValueError):
        verify(5, 256, Y_256, {"x": 5, "t": 256, "y": Y_256})


def test_public_proof_text_is_canonical() -> None:
    proof = prove(5, 256)
    assert encode_proof(proof) == ENCODED
    assert decode_proof(ENCODED) == proof
    assert decode_proof(ENCODED)["pi"] == PI_256
    for bad in (
        ENCODED.replace("t=256", "t=0256"),
        ENCODED.replace("x=5", "x=05"),
        ENCODED.replace("N=ffffff", "N=FFFFFF"),
        ENCODED.replace("N=ffffffd9ffff5ae80018819", "N=ffffffd9ffff5ae80018818"),
        ENCODED + " ",
    ):
        with pytest.raises(ValueError):
            decode_proof(bad)


def test_public_staged_flow() -> None:
    state = open_vdf(5, 256)
    assert state["phase"] == "opened"
    with pytest.raises(ValueError):
        prove_vdf(state)
    state = evaluate_vdf(state)
    assert state["phase"] == "evaluated"
    assert state["y"] == Y_256
    with pytest.raises(ValueError):
        verify_vdf(state)
    state = prove_vdf(state)
    assert state["phase"] == "proved"
    state = verify_vdf(state)
    assert state["phase"] == "verified"
    with pytest.raises(ValueError):
        evaluate_vdf(state)


def test_public_verifier_rejects_bad_inputs() -> None:
    proof = prove(5, 256)
    assert verify(5, 256, Y_256, proof) is True
    for bad_pi in (0, MODULUS, -1):
        tampered = dict(proof)
        tampered["pi"] = bad_pi
        with pytest.raises(ValueError):
            verify(5, 256, Y_256, tampered)
    with pytest.raises(ValueError):
        verify(5, 0, Y_256, proof)
    with pytest.raises(ValueError):
        verify(5, 5001, Y_256, proof)
    with pytest.raises(ValueError):
        verify(5, 256, 0, proof)