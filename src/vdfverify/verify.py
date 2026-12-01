"""Wesolowski style verifiable delay over a fixed RSA modulus.

Evaluation is sequential: the base is squared ``t`` times.  The proof uses a
Fiat-Shamir challenge derived from the modulus, base, output and delay, and
verification checks  pi**l * x**(2**t mod l) == y  together with the gcd and
range conditions.  The staged flow is opened -> evaluated -> proved ->
verified; a rejected proof never advances the state.
"""

from __future__ import annotations

import hashlib
import hmac
import math
import re

_PRIME_P = 2305843009213688669
_PRIME_Q = 2147483629
_MODULUS = _PRIME_P * _PRIME_Q
_MAX_DELAY = 5000
_PROOF_TEXT = re.compile(
    r"^vdf1 N=(0|[1-9a-f][0-9a-f]{0,23}) x=(0|[1-9a-f][0-9a-f]{0,23}) t=([1-9][0-9]*)"
    r" y=(0|[1-9a-f][0-9a-f]{0,23}) pi=(0|[1-9a-f][0-9a-f]{0,23})\Z"
)


def _digest(data):
    return hashlib.sha256(data).digest()


def _is_int(value):
    return type(value) is int


def _check_base(x):
    if not _is_int(x) or not (2 <= x < _MODULUS):
        raise ValueError("invalid base")
    if math.gcd(x, _MODULUS) != 1:
        raise ValueError("invalid base")
    return x


def _check_delay(t):
    if not _is_int(t) or not (1 <= t <= _MAX_DELAY):
        raise ValueError("invalid delay")
    return t


def challenge(x, y, t):
    """Derive the odd Fiat-Shamir challenge for one statement."""
    _check_base(x)
    if not _is_int(y) or not (0 <= y < _MODULUS):
        raise ValueError("invalid output")
    _check_delay(t)
    data = (
        b"vdf-challenge|"
        + _MODULUS.to_bytes(12, "big")
        + x.to_bytes(12, "big")
        + y.to_bytes(12, "big")
        + t.to_bytes(4, "big")
    )
    return int.from_bytes(_digest(data)[:8], "big") | 1


def evaluate(x, t):
    """Square the base sequentially ``t`` times."""
    _check_base(x)
    _check_delay(t)
    value = x
    for _round in range(t):
        value = value * value % _MODULUS
    return value


def prove(x, t):
    """Produce the Wesolowski proof for a fresh evaluation."""
    _check_base(x)
    _check_delay(t)
    y = evaluate(x, t)
    l = challenge(x, y, t)
    quotient = (1 << t) // l
    pi = pow(x, quotient, _MODULUS)
    return {"x": x, "t": t, "y": y, "pi": pi}


def verify(x, t, y, proof):
    """Check the relation, ranges and statement binding."""
    _check_base(x)
    _check_delay(t)
    if not _is_int(y) or not (0 <= y < _MODULUS):
        raise ValueError("invalid output")
    if not isinstance(proof, dict) or frozenset(proof) != frozenset(
        ("x", "t", "y", "pi")
    ):
        raise ValueError("invalid proof")
    if proof["x"] != x or proof["t"] != t or proof["y"] != y:
        raise ValueError("invalid proof")
    pi = proof["pi"]
    if not _is_int(pi) or not (0 < pi < _MODULUS):
        raise ValueError("invalid proof")
    l = challenge(x, y, t)
    remainder = (1 << t) % l
    left = pow(pi, l, _MODULUS) * pow(x, remainder, _MODULUS) % _MODULUS
    return hmac.compare_digest(
        left.to_bytes(12, "big"), y.to_bytes(12, "big")
    )


def encode_proof(proof):
    """Render a proof as canonical lowercase text."""
    if not isinstance(proof, dict) or frozenset(proof) != frozenset(
        ("x", "t", "y", "pi")
    ):
        raise ValueError("invalid proof")
    for field in ("x", "y"):
        if not _is_int(proof[field]) or not (0 <= proof[field] < _MODULUS):
            raise ValueError("invalid proof")
    if not _is_int(proof["pi"]) or not (0 < proof["pi"] < _MODULUS):
        raise ValueError("invalid proof")
    _check_delay(proof["t"])
    return "vdf1 N=%x x=%x t=%d y=%x pi=%x" % (
        _MODULUS,
        proof["x"],
        proof["t"],
        proof["y"],
        proof["pi"],
    )


def decode_proof(text):
    """Parse and validate canonical proof text."""
    if not isinstance(text, str):
        raise ValueError("invalid proof")
    match = _PROOF_TEXT.match(text)
    if match is None:
        raise ValueError("invalid proof")
    if match.group(1) != "%x" % _MODULUS:
        raise ValueError("invalid proof")
    proof = {
        "x": int(match.group(2), 16),
        "t": int(match.group(3)),
        "y": int(match.group(4), 16),
        "pi": int(match.group(5), 16),
    }
    _check_base(proof["x"])
    _check_delay(proof["t"])
    if not (0 <= proof["y"] < _MODULUS) or not (0 < proof["pi"] < _MODULUS):
        raise ValueError("invalid proof")
    return proof


def open_vdf(x, t):
    """Stage 1: validate a delay statement."""
    _check_base(x)
    _check_delay(t)
    return {"phase": "opened", "x": x, "t": t, "y": None, "proof": None}


def evaluate_vdf(state):
    """Stage 2: run the sequential evaluation."""
    if state.get("phase") != "opened":
        raise ValueError("bad phase")
    evaluated = dict(state)
    evaluated["y"] = evaluate(state["x"], state["t"])
    evaluated["phase"] = "evaluated"
    return evaluated


def prove_vdf(state):
    """Stage 3: attach the Fiat-Shamir proof."""
    if state.get("phase") != "evaluated":
        raise ValueError("bad phase")
    proved = dict(state)
    proved["proof"] = prove(state["x"], state["t"])
    proved["phase"] = "proved"
    return proved


def verify_vdf(state, proof=None):
    """Stage 4: verify the attached proof; failure leaves state untouched."""
    if state.get("phase") != "proved":
        raise ValueError("bad phase")
    if proof is None:
        proof = state["proof"]
    if not isinstance(proof, dict):
        raise ValueError("invalid proof")
    if (
        proof.get("x") != state["x"]
        or proof.get("t") != state["t"]
        or proof.get("y") != state["y"]
    ):
        raise ValueError("invalid proof")
    if not verify(state["x"], state["t"], state["y"], proof):
        raise ValueError("proof rejected")
    verified = dict(state)
    verified["proof"] = proof
    verified["phase"] = "verified"
    return verified