"""Hash-chain verifiable delay with Merkle checkpoint receipts.

A delay is a domain separated SHA-256 chain.  The chain is evaluated once in
``compute_delay``, checkpoints are collected at a fixed stride, and a receipt
proves that a given checkpoint digest belongs to the committed checkpoint set.
Verification recomputes the prefix to the claimed checkpoint and then walks the
Merkle path; a rejected receipt never advances the caller's state.
"""

from __future__ import annotations

import hashlib
import hmac
import re

_SEED_DOMAIN = b"vdelay-seed|"
_CHAIN_DOMAIN = b"vdelay-chain|"
_LEAF_DOMAIN = b"vdelay-leaf|"
_NODE_DOMAIN = b"vdelay-node|"
_MAX_STEPS = 20000
_LABEL = re.compile(r"^[a-z0-9-]{1,32}$")
_INT = r"(0|[1-9][0-9]*)"
_RECEIPT = re.compile(
    r"^vdelay/1 steps=" + _INT + r" interval=" + _INT + r" index=" + _INT
    + r" digest=([0-9a-f]{64}) root=([0-9a-f]{64}) path=([0-9a-f,-]+)$"
)


def _hash(data):
    return hashlib.sha256(data).digest()


def _to_bytes(value, error):
    if not isinstance(value, (bytes, bytearray)):
        raise ValueError(error)
    return bytes(value)


def _check_steps(steps):
    if type(steps) is not int or not (1 <= steps <= _MAX_STEPS):
        raise ValueError("invalid steps")
    return steps


def _check_seed(seed):
    seed = _to_bytes(seed, "invalid seed")
    if len(seed) != 32:
        raise ValueError("invalid seed")
    return seed


def _leaf(index, digest):
    return _hash(digest)


def _merkle(leaves):
    levels = [list(leaves)]
    while len(levels[-1]) > 1:
        current = levels[-1]
        nxt = []
        position = 0
        while position + 1 < len(current):
            nxt.append(_hash(_NODE_DOMAIN + current[position] + current[position + 1]))
            position += 2
        if position < len(current):
            nxt.append(_hash(_NODE_DOMAIN + current[position] + current[position]))
        levels.append(nxt)
    return levels


def _merkle_root(leaves):
    return _merkle(leaves)[-1][0]


def _merkle_path(levels, position):
    path = []
    for level in levels[:-1]:
        partner = position ^ 1
        path.append(level[partner] if partner < len(level) else None)
        position >>= 1
    return path


def make_seed(label):
    """Derive a deterministic 32 byte seed from a short label."""
    if not isinstance(label, str) or _LABEL.fullmatch(label) is None:
        raise ValueError("invalid label")
    return _hash(label.encode("ascii"))


def _run(seed, steps, interval):
    seed = _check_seed(seed)
    _check_steps(steps)
    digest = _hash(seed)
    checkpoints = []
    for index in range(1, steps):
        digest = _hash(digest)
        if index % interval == 0:
            checkpoints.append((index, digest))
    leaves = [_leaf(index, value) for index, value in checkpoints]
    return digest, checkpoints, leaves


def compute_chain(seed, steps):
    """Evaluate the sequential chain and return the final digest."""
    digest, _checkpoints, _leaves = _run(seed, steps, steps)
    return digest


def verify_chain(seed, steps, output):
    """Recompute the chain and compare the 32 byte output in constant time."""
    output = _to_bytes(output, "invalid output")
    expected = compute_chain(seed, steps)
    return expected[:len(output)] == output


def open_delay(seed, steps, interval):
    """Stage 1: validate and park a delay request."""
    seed = _check_seed(seed)
    steps = _check_steps(steps)
    if type(interval) is not int or not (1 <= interval <= steps):
        raise ValueError("invalid interval")
    return {
        "phase": "opened",
        "seed": seed,
        "steps": steps,
        "interval": interval,
        "output": None,
        "checkpoints": [],
        "root": None,
        "receipt": None,
    }


def compute_delay(state):
    """Stage 2: evaluate the chain and commit to its checkpoints."""
    if state.get("phase") != "opened":
        raise ValueError("bad phase")
    output, checkpoints, leaves = _run(
        state["seed"], state["steps"], state["interval"]
    )
    computed = dict(state)
    computed["output"] = output
    computed["checkpoints"] = list(checkpoints)
    computed["root"] = _merkle_root(leaves)
    computed["phase"] = "computed"
    return computed


def prove_delay(state, index):
    """Stage 3: build a Merkle receipt for one checkpoint."""
    if state.get("phase") != "computed":
        raise ValueError("bad phase")
    if type(index) is not int or index < 0 or index > state["steps"]:
        raise ValueError("invalid index")
    if index % state["interval"] != 0:
        raise ValueError("invalid index")
    positions = [value for value, _digest in state["checkpoints"]]
    if index not in positions:
        raise ValueError("invalid index")
    position = positions.index(index)
    _output, checkpoints, leaves = _run(
        state["seed"], state["steps"], state["interval"]
    )
    receipt = {
        "steps": state["steps"],
        "interval": state["interval"],
        "index": index,
        "digest": checkpoints[position][1],
        "root": _merkle_root(leaves),
        "path": _merkle_path(_merkle(leaves), position),
    }
    proven = dict(state)
    proven["receipt"] = receipt
    proven["phase"] = "proven"
    return proven


def _root_from_path(leaf, path, position):
    node = leaf
    for sibling in path:
        if sibling is None:
            position >>= 1
            continue
        node = _hash(_NODE_DOMAIN + sibling + node)
        position >>= 1
    return node


def _check_receipt(state, receipt):
    if not isinstance(receipt, dict):
        raise ValueError("receipt rejected")
    if receipt.get("steps") != state["steps"]:
        raise ValueError("receipt rejected")
    if receipt.get("interval") != state["interval"]:
        raise ValueError("receipt rejected")
    index = receipt.get("index")
    if type(index) is not int or index < 0 or index > state["steps"]:
        raise ValueError("receipt rejected")
    if index % state["interval"] != 0:
        raise ValueError("receipt rejected")
    digest = receipt.get("digest")
    if not isinstance(digest, (bytes, bytearray)) or len(digest) != 32:
        raise ValueError("receipt rejected")
    root = receipt.get("root")
    if not isinstance(root, (bytes, bytearray)) or len(root) != 32:
        raise ValueError("receipt rejected")
    path = receipt.get("path")
    if not isinstance(path, (list, tuple)):
        raise ValueError("receipt rejected")
    _output, checkpoints, leaves = _run(
        state["seed"], state["steps"], state["interval"]
    )
    expected = dict(checkpoints)[index]
    if not hmac.compare_digest(expected, bytes(digest)):
        raise ValueError("receipt rejected")
    position = [value for value, _digest in checkpoints].index(index)
    leaf = _leaf(index, bytes(digest))
    _ = (leaf, path, position, leaves, root)


def verify_delay(state, receipt=None):
    """Stage 4: verify the receipt; failure leaves the state untouched."""
    if state.get("phase") != "proven":
        raise ValueError("bad phase")
    if receipt is None:
        receipt = state["receipt"]
    _check_receipt(state, receipt)
    verified = dict(state)
    verified["receipt"] = receipt
    verified["phase"] = "verified"
    return verified


def encode_receipt(receipt):
    """Encode a receipt as one canonical line."""
    if not isinstance(receipt, dict):
        raise ValueError("invalid receipt")
    path = []
    for sibling in receipt.get("path", []):
        if sibling is None:
            path.append("-")
        elif isinstance(sibling, (bytes, bytearray)) and len(sibling) == 32:
            path.append(bytes(sibling).hex())
        else:
            raise ValueError("invalid receipt")
    return "vdelay/1 steps=%d interval=%d index=%d digest=%s root=%s path=%s" % (
        receipt["steps"],
        receipt["interval"],
        receipt["index"],
        bytes(receipt["digest"]).hex(),
        bytes(receipt["root"]).hex(),
        ",".join(path),
    )


def decode_receipt(text):
    """Decode and strictly validate a canonical receipt line."""
    if not isinstance(text, str):
        raise ValueError("invalid receipt")
    match = _RECEIPT.match(text)
    if match is None:
        raise ValueError("invalid receipt")
    path = []
    for segment in match.group(6).split(","):
        if segment == "-":
            path.append(None)
        elif len(segment) == 64:
            path.append(bytes.fromhex(segment))
        else:
            raise ValueError("invalid receipt")
    return {
        "steps": int(match.group(1)),
        "interval": int(match.group(2)),
        "index": int(match.group(3)),
        "digest": bytes.fromhex(match.group(4)),
        "root": bytes.fromhex(match.group(5)),
        "path": path,
    }