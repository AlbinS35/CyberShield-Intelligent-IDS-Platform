"""
Pure-Python SHA-256 Merkle Tree with RFC 6962-style domain separation.

Domain separation:
  - Leaves:         SHA-256(0x00 || leaf_bytes)
  - Internal nodes: SHA-256(0x01 || left_digest || right_digest)
Odd nodes at any level are promoted without duplication.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Dict, List, Sequence, Union

LeafInput = Union[bytes, bytearray, str]
ProofStep = Dict[str, str]


def _to_leaf_bytes(leaf: LeafInput) -> bytes:
    if isinstance(leaf, (bytes, bytearray)):
        return bytes(leaf)
    if isinstance(leaf, str):
        return leaf.encode("utf-8")
    raise TypeError(f"Unsupported leaf type: {type(leaf).__name__}")


def hash_leaf(leaf: LeafInput) -> bytes:
    """Compute domain-separated leaf digest: SHA-256(0x00 || leaf_bytes)."""
    return hashlib.sha256(b"\x00" + _to_leaf_bytes(leaf)).digest()


def hash_internal(left: bytes, right: bytes) -> bytes:
    """Compute domain-separated internal node digest: SHA-256(0x01 || left || right)."""
    return hashlib.sha256(b"\x01" + left + right).digest()


@dataclass(frozen=True)
class MerkleTree:
    levels: List[List[bytes]]
    root: str
    leaf_count: int

    def get_proof(self, index: int) -> List[ProofStep]:
        if not isinstance(index, int) or isinstance(index, bool):
            raise TypeError("index must be an integer")
        if index < 0 or index >= self.leaf_count:
            raise IndexError(f"Leaf index {index} out of range [0, {self.leaf_count})")

        proof: List[ProofStep] = []
        idx = index
        # Walk up all levels except the final root level
        for level in self.levels[:-1]:
            if idx % 2 == 0:
                sib_idx = idx + 1
                if sib_idx < len(level):
                    proof.append({"position": "right", "hash": level[sib_idx].hex()})
                # Else odd tail node: promoted without duplication, no sibling entry needed
            else:
                sib_idx = idx - 1
                proof.append({"position": "left", "hash": level[sib_idx].hex()})
            idx //= 2
        return proof


def build_tree(leaves: Sequence[LeafInput]) -> MerkleTree:
    """Build a SHA-256 Merkle tree from non-empty leaves (odd nodes promoted)."""
    if not leaves:
        raise ValueError("Cannot build Merkle tree from empty leaves.")

    current: List[bytes] = [hash_leaf(leaf) for leaf in leaves]
    levels: List[List[bytes]] = [current]

    while len(current) > 1:
        nxt: List[bytes] = []
        for i in range(0, len(current), 2):
            if i + 1 < len(current):
                nxt.append(hash_internal(current[i], current[i + 1]))
            else:
                # Odd node promotion (no duplication)
                nxt.append(current[i])
        levels.append(nxt)
        current = nxt

    return MerkleTree(levels=levels, root=current[0].hex(), leaf_count=len(leaves))


def get_proof(tree_or_leaves: Union[MerkleTree, Sequence[LeafInput]], index: int) -> List[ProofStep]:
    """Return the Merkle inclusion proof path for leaf at `index`."""
    tree = tree_or_leaves if isinstance(tree_or_leaves, MerkleTree) else build_tree(tree_or_leaves)
    return tree.get_proof(index)


def verify_proof(leaf: LeafInput, proof: Sequence[ProofStep], root: str) -> bool:
    """Verify a Merkle inclusion proof against an expected hex root."""
    if not isinstance(root, str) or len(root) != 64:
        return False
    try:
        expected_root = bytes.fromhex(root)
    except ValueError:
        return False

    try:
        current = hash_leaf(leaf)
        for step in proof:
            if not isinstance(step, dict):
                return False
            pos = step.get("position")
            sib_hex = step.get("hash")
            if pos not in ("left", "right") or not isinstance(sib_hex, str) or len(sib_hex) != 64:
                return False
            sibling = bytes.fromhex(sib_hex)
            if pos == "left":
                current = hash_internal(sibling, current)
            else:
                current = hash_internal(current, sibling)
        return current == expected_root
    except (TypeError, ValueError):
        return False
