"""Pure unit tests for forensics.merkle (no Django dependency)."""

import hashlib
import unittest

from forensics.merkle import build_tree, get_proof, hash_internal, hash_leaf, verify_proof


class MerklePureModuleTest(unittest.TestCase):
    def test_domain_separation_and_odd_node_promotion(self):
        # Verify 0x00 leaf prefix and 0x01 internal node prefix
        raw = b"event-hash-1"
        self.assertEqual(hash_leaf(raw), hashlib.sha256(b"\x00" + raw).digest())

        leaves = ["leaf-0", "leaf-1", "leaf-2"]
        tree = build_tree(leaves)
        h0, h1, h2 = hash_leaf("leaf-0"), hash_leaf("leaf-1"), hash_leaf("leaf-2")
        n01 = hash_internal(h0, h1)
        expected_root = hash_internal(n01, h2).hex()  # odd h2 promoted, NOT duplicated
        self.assertEqual(tree.root, expected_root)

        # Proof for promoted leaf 2 skips level 0 and only includes N01 on left
        p2 = tree.get_proof(2)
        self.assertEqual(p2, [{"position": "left", "hash": n01.hex()}])
        self.assertTrue(verify_proof("leaf-2", p2, expected_root))

    def test_tree_sizes_and_tamper_detection(self):
        for n in (1, 2, 3, 7, 8, 1000):
            leaves = [f"tx-{n}-{i}" for i in range(n)]
            tree = build_tree(leaves)
            tree_repeat = build_tree(leaves)
            self.assertEqual(tree.root, tree_repeat.root)

            for idx in range(n):
                proof = get_proof(tree, idx)
                self.assertTrue(verify_proof(leaves[idx], proof, tree.root), msg=f"n={n} idx={idx}")

            # Tampered leaf fails
            self.assertFalse(verify_proof("tampered-leaf", get_proof(tree, 0), tree.root))

            # Tampered root fails
            bad_root = ("0" if tree.root[0] != "0" else "1") + tree.root[1:]
            self.assertFalse(verify_proof(leaves[0], get_proof(tree, 0), bad_root))

            # Tampered proof fails (flip sibling hash or direction when proof is non-empty)
            if n >= 2:
                proof0 = [dict(step) for step in get_proof(tree, 0)]
                h0 = proof0[0]["hash"]
                proof0[0]["hash"] = ("a" if h0[0] != "a" else "b") + h0[1:]
                self.assertFalse(verify_proof(leaves[0], proof0, tree.root))

                proof0_pos = [dict(step) for step in get_proof(tree, 0)]
                proof0_pos[0]["position"] = "left"
                self.assertFalse(verify_proof(leaves[0], proof0_pos, tree.root))

    def test_empty_leaves_raises(self):
        with self.assertRaises(ValueError):
            build_tree([])
