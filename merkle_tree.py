"""SHA-256 Merkle tree with inclusion proofs.

Design choices (documented because they change the root):
- Leaf hash: ``sha256(raw_leaf_bytes)`` — leaves are hashed once,
  no domain-separation prefix.
- Internal node: ``sha256(min(a, b) + max(a, b))`` — pairs are
  *sorted* before hashing, so proofs do not need left/right flags.
  The trade-off: the tree does not commit to leaf order within a
  pair, which is fine for set-membership proofs (allowlists etc.)
  but not if position matters.
- An odd node at any level is promoted to the next level unchanged
  (not duplicated, not hashed with itself).

This is a plain SHA-256 tree, not the Keccak/OpenZeppelin variant
used by most EVM airdrop contracts — roots will not match those.
"""

import argparse
import hashlib
import sys


def _hash_pair(a: bytes, b: bytes) -> bytes:
    return hashlib.sha256(min(a, b) + max(a, b)).digest()


def leaf_hash(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


class MerkleTree:
    """Build a tree over a list of leaf byte strings."""

    def __init__(self, leaves: list[bytes]):
        if not leaves:
            raise ValueError("cannot build a Merkle tree with no leaves")
        for leaf in leaves:
            if not isinstance(leaf, (bytes, bytearray)):
                raise ValueError(f"leaves must be bytes, got {type(leaf).__name__}")
        self._levels: list[list[bytes]] = [[leaf_hash(bytes(leaf)) for leaf in leaves]]
        while len(self._levels[-1]) > 1:
            level = self._levels[-1]
            nxt = [
                _hash_pair(level[i], level[i + 1])
                for i in range(0, len(level) - 1, 2)
            ]
            if len(level) % 2:
                nxt.append(level[-1])  # odd node promoted unchanged
            self._levels.append(nxt)

    @property
    def root(self) -> bytes:
        return self._levels[-1][0]

    @property
    def leaf_count(self) -> int:
        return len(self._levels[0])

    def proof(self, index: int) -> list[bytes]:
        """Sibling hashes needed to verify leaf ``index``, bottom-up."""
        if not 0 <= index < self.leaf_count:
            raise IndexError(f"leaf index {index} out of range 0..{self.leaf_count - 1}")
        siblings = []
        position = index
        for level in self._levels[:-1]:
            sibling = position + 1 if position % 2 == 0 else position - 1
            if sibling < len(level):
                siblings.append(level[sibling])
            position //= 2
        return siblings


def verify_proof(leaf: bytes, proof: list[bytes], root: bytes) -> bool:
    """True if ``leaf`` with ``proof`` (bottom-up siblings) hashes to ``root``."""
    node = leaf_hash(leaf)
    for sibling in proof:
        node = _hash_pair(node, sibling)
    return node == root


def _leaves_from_args(args) -> list[bytes]:
    leaves = [item.encode("utf-8") for item in (args.leaves or [])]
    if args.file:
        with open(args.file, "r", encoding="utf-8") as handle:
            leaves += [line.rstrip("\n").encode("utf-8")
                       for line in handle if line.strip()]
    if not leaves:
        raise ValueError("give at least one leaf (positional args or --file)")
    return leaves


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Build a SHA-256 Merkle tree (sorted pairs) and proofs."
    )
    parser.add_argument("leaves", nargs="*", help="leaf strings (UTF-8)")
    parser.add_argument("--file", help="file with one leaf per line")
    parser.add_argument("--proof", type=int, metavar="INDEX",
                        help="also print the inclusion proof for leaf INDEX")
    args = parser.parse_args(argv)
    try:
        leaves = _leaves_from_args(args)
        tree = MerkleTree(leaves)
        print(f"leaves: {tree.leaf_count}")
        print(f"root:   {tree.root.hex()}")
        if args.proof is not None:
            proof = tree.proof(args.proof)
            print(f"proof for leaf {args.proof} ({leaves[args.proof]!r}):")
            for sibling in proof:
                print(f"  {sibling.hex()}")
            verified = verify_proof(leaves[args.proof], proof, tree.root)
            print(f"verify: {'OK' if verified else 'FAILED'}")
            if not verified:
                return 1
        return 0
    except (ValueError, IndexError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
