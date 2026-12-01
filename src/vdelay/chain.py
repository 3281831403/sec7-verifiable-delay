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
import struct

_SEED_DOMAIN = b"vdelay-seed|"
_CHAIN_DOMAIN = b"vdelay-chain|"
_LEAF_DOMAIN = b"vdelay-leaf|"
_NODE_DOMAIN = b"vdelay-node|"
_MAX_STEPS = 20000
_LABEL = re.compile(r"^[a-z0-9-]{1,32}$")
_INT = r"(0|[1-9][0-9]*)"
_HEX64 = r"[0-9a-f]{64}"
_PATH_SEGMENT = r"(?:-|" + _HEX64 + r")"
_RECEIPT = re.compile(
    r"^vdelay/1 steps=" + _INT + r" interval=" + _INT + r" index=" + _INT
    + r" digest=(" + _HEX64 + r") root=(" + _HEX64 + r")"
    + r" path=(" + _PATH_SEGMENT + r"(?:," + _PATH_SEGMENT + r")*)$"
)

__all__ = [
    "compute_chain",
    "compute_delay",
    "decode_receipt",
    "encode_receipt",
    "make_seed",
    "open_delay",
    "prove_delay",
    "verify_chain",
    "verify_delay",
]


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


def _check_interval(interval, steps):
    if type(interval) is not int or not (1 <= interval <= steps):
        raise ValueError("invalid interval")
    if steps % interval != 0:
        raise ValueError("invalid interval")
    return interval


def _check_seed(seed):
    seed = _to_bytes(seed, "invalid seed")
    if len(seed) != 32:
        raise ValueError("invalid seed")
    return seed


def _leaf(index, digest):
    # Domain separated leaf with the checkpoint index bound in.
    return _hash(_LEAF_DOMAIN + struct.pack("<I", index) + digest)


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
            # Odd node out: promote it unchanged instead of hashing it twice.
            nxt.append(current[position])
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


def _path_length(leaf_count):
    # ceil(log2(leaf_count)); leaf_count is always at least 2.
    return (leaf_count - 1).bit_length()


def _checkpoint_count(steps, interval):
    return steps // interval + 1


def make_seed(label):
    """Derive a deterministic 32 byte seed from a short label."""
    if not isinstance(label, str) or _LABEL.fullmatch(label) is None:
        raise ValueError("invalid label")
    return _hash(_SEED_DOMAIN + label.encode("ascii"))


def _run(seed, steps, interval):
    seed = _check_seed(seed)
    steps = _check_steps(steps)
    interval = _check_interval(interval, steps)
    digest = _hash(_CHAIN_DOMAIN + seed)
    checkpoints = [(0, digest)]
    for index in range(1, steps + 1):
        digest = _hash(_CHAIN_DOMAIN + digest)
        if index % interval == 0:
            checkpoints.append((index, digest))
    leaves = [_leaf(index, value) for index, value in checkpoints]
    return digest, checkpoints, leaves


def compute_chain(seed, steps):
    """Evaluate the sequential chain and return the 32 byte final digest."""
    seed = _check_seed(seed)
    steps = _check_steps(steps)
    digest = _hash(_CHAIN_DOMAIN + seed)
    for _ in range(steps):
        digest = _hash(_CHAIN_DOMAIN + digest)
    return digest


def verify_chain(seed, steps, output):
    """Recompute the chain and compare the 32 byte output in constant time."""
    output = _to_bytes(output, "invalid output")
    if len(output) != 32:
        raise ValueError("invalid output")
    expected = compute_chain(seed, steps)
    return hmac.compare_digest(expected, output)


def open_delay(seed, steps, interval):
    """Stage 1: validate and park a delay request."""
    seed = _check_seed(seed)
    steps = _check_steps(steps)
    interval = _check_interval(interval, steps)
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
    _output, checkpoints, leaves = _run(
        state["seed"], state["steps"], state["interval"]
    )
    positions = [value for value, _digest in checkpoints]
    if index not in positions:
        raise ValueError("invalid index")
    position = positions.index(index)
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
        if sibling is not None:
            if position & 1:
                node = _hash(_NODE_DOMAIN + sibling + node)
            else:
                node = _hash(_NODE_DOMAIN + node + sibling)
        position >>= 1
    return node


def _check_receipt(state, receipt):
    if not isinstance(receipt, dict):
        raise ValueError("receipt rejected")
    steps = receipt.get("steps")
    interval = receipt.get("interval")
    index = receipt.get("index")
    if type(steps) is not int or steps != state["steps"]:
        raise ValueError("receipt rejected")
    if type(interval) is not int or interval != state["interval"]:
        raise ValueError("receipt rejected")
    if type(index) is not int or index < 0 or index > steps:
        raise ValueError("receipt rejected")
    if index % interval != 0:
        raise ValueError("receipt rejected")
    digest = receipt.get("digest")
    if not isinstance(digest, (bytes, bytearray)) or len(digest) != 32:
        raise ValueError("receipt rejected")
    digest = bytes(digest)
    root = receipt.get("root")
    if not isinstance(root, (bytes, bytearray)) or len(root) != 32:
        raise ValueError("receipt rejected")
    root = bytes(root)
    path = receipt.get("path")
    if not isinstance(path, (list, tuple)):
        raise ValueError("receipt rejected")
    for sibling in path:
        if sibling is not None and (
            not isinstance(sibling, (bytes, bytearray)) or len(sibling) != 32
        ):
            raise ValueError("receipt rejected")
    path = [None if sibling is None else bytes(sibling) for sibling in path]
    expected_length = _path_length(_checkpoint_count(steps, interval))
    if len(path) != expected_length:
        raise ValueError("receipt rejected")

    _output, checkpoints, leaves = _run(state["seed"], steps, interval)
    if index not in [value for value, _digest in checkpoints]:
        raise ValueError("receipt rejected")
    position = [value for value, _digest in checkpoints].index(index)

    # Recompute the chain prefix from the seed up to the claimed checkpoint.
    digest_at_index = _hash(_CHAIN_DOMAIN + state["seed"])
    for step in range(1, index + 1):
        digest_at_index = _hash(_CHAIN_DOMAIN + digest_at_index)
    if not hmac.compare_digest(digest_at_index, digest):
        raise ValueError("receipt rejected")

    # Rebuild the leaf, walk the Merkle path, and bind the result to both the
    # receipt root and the actual committed root.
    leaf = _leaf(index, digest)
    walk_root = _root_from_path(leaf, path, position)
    actual_root = _merkle_root(leaves)
    if not hmac.compare_digest(walk_root, actual_root):
        raise ValueError("receipt rejected")
    if not hmac.compare_digest(root, actual_root):
        raise ValueError("receipt rejected")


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


def _check_canonical(receipt):
    if not isinstance(receipt, dict):
        raise ValueError("invalid receipt")
    steps = receipt.get("steps")
    if type(steps) is not int or not (1 <= steps <= _MAX_STEPS):
        raise ValueError("invalid receipt")
    interval = receipt.get("interval")
    if type(interval) is not int or not (1 <= interval <= steps) or steps % interval:
        raise ValueError("invalid receipt")
    index = receipt.get("index")
    if type(index) is not int or index < 0 or index > steps or index % interval:
        raise ValueError("invalid receipt")
    digest = receipt.get("digest")
    if not isinstance(digest, (bytes, bytearray)) or len(digest) != 32:
        raise ValueError("invalid receipt")
    root = receipt.get("root")
    if not isinstance(root, (bytes, bytearray)) or len(root) != 32:
        raise ValueError("invalid receipt")
    path = receipt.get("path")
    if not isinstance(path, (list, tuple)):
        raise ValueError("invalid receipt")
    if len(path) != _path_length(_checkpoint_count(steps, interval)):
        raise ValueError("invalid receipt")
    for sibling in path:
        if sibling is not None and (
            not isinstance(sibling, (bytes, bytearray)) or len(sibling) != 32
        ):
            raise ValueError("invalid receipt")
    return steps, interval, index, bytes(digest), bytes(root), path


def encode_receipt(receipt):
    """Encode a receipt as one canonical line."""
    steps, interval, index, digest, root, path = _check_canonical(receipt)
    segments = []
    for sibling in path:
        segments.append("-" if sibling is None else bytes(sibling).hex())
    return "vdelay/1 steps=%d interval=%d index=%d digest=%s root=%s path=%s" % (
        steps,
        interval,
        index,
        digest.hex(),
        root.hex(),
        ",".join(segments),
    )


def decode_receipt(text):
    """Decode and strictly validate a canonical receipt line."""
    if not isinstance(text, str):
        raise ValueError("invalid receipt")
    match = _RECEIPT.fullmatch(text)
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
    receipt = {
        "steps": int(match.group(1)),
        "interval": int(match.group(2)),
        "index": int(match.group(3)),
        "digest": bytes.fromhex(match.group(4)),
        "root": bytes.fromhex(match.group(5)),
        "path": path,
    }
    _check_canonical(receipt)
    return receipt
