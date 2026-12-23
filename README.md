# merkle-tree-builder

SHA-256 Merkle tree with inclusion proofs. Pure Python, standard
library only.

Design choices (they change the root, so they are documented):

- Leaf hash: `sha256(raw_leaf_bytes)`, no domain-separation prefix.
- Internal node: `sha256(min(a, b) + max(a, b))` — pairs are
  **sorted** before hashing, so proofs need no left/right flags.
  Trade-off: the tree commits to set membership, not to leaf
  position within a pair.
- An odd node at any level is promoted to the next level unchanged
  (not duplicated, not hashed with itself).

## Usage

```bash
python3 merkle_tree.py alice bob carol dave --proof 2
python3 merkle_tree.py --file leaves.txt --proof 0   # one leaf per line
```

Actual output:

```
leaves: 4
root:   1f2829c665271766c82831f6b472b40aad1ac9d27aa91aa1523f1f84984485f9
proof for leaf 2 (b'carol'):
  61ea0803f8853523b777d414ace3130cd4d3f92de2cd7ff8695c337d79c2eeee
  cb57721dc3aa8df0eef91989560b053a86be98131f45650bd1c3955e0167ef17
verify: OK
```

As a library:

```python
from merkle_tree import MerkleTree, verify_proof

tree = MerkleTree([b"alice", b"bob", b"carol", b"dave"])
tree.root.hex()
proof = tree.proof(2)
verify_proof(b"carol", proof, tree.root)  # True
```

## Tests

```bash
python3 -m unittest -v
```

12 tests: hand-computed roots for 1/2/3 leaves, sorted-pair
behaviour, odd-node promotion, proof verification for every leaf at
sizes 1–17, and rejection of wrong leaves / tampered proofs /
proofs from another tree.

## Limitations

- Plain SHA-256, **not** the Keccak-256 / OpenZeppelin
  `MerkleProof` convention used by most EVM airdrop contracts —
  roots from this tool will not verify on-chain there.
- Leaves are raw bytes (UTF-8 strings via the CLI); no ABI encoding
  of addresses/amounts, no double-hashing of leaves.
- Whole tree is built in memory; not meant for millions of leaves.
