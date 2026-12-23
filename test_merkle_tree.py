import hashlib
import unittest

from merkle_tree import MerkleTree, leaf_hash, verify_proof


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


class RootTests(unittest.TestCase):
    def test_single_leaf_root_is_leaf_hash(self):
        tree = MerkleTree([b"only"])
        self.assertEqual(tree.root, sha256(b"only"))
        self.assertEqual(tree.proof(0), [])

    def test_two_leaves_sorted_pair(self):
        a, b = sha256(b"alice"), sha256(b"bob")
        expected = sha256(min(a, b) + max(a, b))
        self.assertEqual(MerkleTree([b"alice", b"bob"]).root, expected)
        # Sorted pairs: swapping the two leaves gives the same root.
        self.assertEqual(MerkleTree([b"bob", b"alice"]).root, expected)

    def test_odd_leaf_promoted_unchanged(self):
        a, b, c = sha256(b"a"), sha256(b"b"), sha256(b"c")
        pair = sha256(min(a, b) + max(a, b))
        expected = sha256(min(pair, c) + max(pair, c))
        self.assertEqual(MerkleTree([b"a", b"b", b"c"]).root, expected)

    def test_root_changes_when_leaf_changes(self):
        self.assertNotEqual(
            MerkleTree([b"a", b"b"]).root,
            MerkleTree([b"a", b"c"]).root,
        )

    def test_empty_tree_rejected(self):
        with self.assertRaises(ValueError):
            MerkleTree([])

    def test_non_bytes_leaf_rejected(self):
        with self.assertRaises(ValueError):
            MerkleTree(["not-bytes"])


class ProofTests(unittest.TestCase):
    def test_every_leaf_proves_in_various_sizes(self):
        for size in [1, 2, 3, 4, 5, 7, 8, 16, 17]:
            leaves = [f"leaf-{i}".encode() for i in range(size)]
            tree = MerkleTree(leaves)
            for index, leaf in enumerate(leaves):
                self.assertTrue(
                    verify_proof(leaf, tree.proof(index), tree.root),
                    f"size={size} index={index}",
                )

    def test_wrong_leaf_fails_verification(self):
        tree = MerkleTree([b"alice", b"bob", b"carol", b"dave"])
        self.assertFalse(verify_proof(b"mallory", tree.proof(0), tree.root))

    def test_tampered_proof_fails(self):
        tree = MerkleTree([b"alice", b"bob", b"carol", b"dave"])
        proof = tree.proof(1)
        proof[0] = sha256(b"tampered")
        self.assertFalse(verify_proof(b"bob", proof, tree.root))

    def test_proof_from_other_tree_fails(self):
        tree_a = MerkleTree([b"alice", b"bob"])
        tree_b = MerkleTree([b"alice", b"carol"])
        self.assertFalse(verify_proof(b"alice", tree_a.proof(0), tree_b.root))

    def test_proof_index_out_of_range(self):
        tree = MerkleTree([b"a", b"b"])
        with self.assertRaises(IndexError):
            tree.proof(2)
        with self.assertRaises(IndexError):
            tree.proof(-1)

    def test_leaf_hash_is_plain_sha256(self):
        self.assertEqual(leaf_hash(b"hello"), sha256(b"hello"))


if __name__ == "__main__":
    unittest.main()
