package sigstore_test

import (
	"crypto/sha256"
	"fmt"
	"slices"
	"testing"

	"go.farcloser.world/trust/internal/sigstore"
)

// The tree of RFC 6962, as the RFC states it and not as a proof is walked:
// the hash of entries, and the path from one of them to it.

func leafHash(entry []byte) []byte {
	hash := sha256.Sum256(append([]byte{0}, entry...))

	return hash[:]
}

func nodeHash(left, right []byte) []byte {
	hash := sha256.Sum256(slices.Concat([]byte{1}, left, right))

	return hash[:]
}

// split is the largest power of two smaller than a number of entries.
func split(entries int) int {
	half := 1
	for half*2 < entries {
		half *= 2
	}

	return half
}

func rootOf(entries [][]byte) []byte {
	if len(entries) == 1 {
		return leafHash(entries[0])
	}

	half := split(len(entries))

	return nodeHash(rootOf(entries[:half]), rootOf(entries[half:]))
}

func pathTo(place int, entries [][]byte) [][]byte {
	if len(entries) == 1 {
		return nil
	}

	half := split(len(entries))
	if place < half {
		return append(pathTo(place, entries[:half]), rootOf(entries[half:]))
	}

	return append(pathTo(place-half, entries[half:]), rootOf(entries[:half]))
}

// grown is a tree of a number of entries, each unlike the others.
func grown(entries int) [][]byte {
	tree := make([][]byte, entries)
	for place := range tree {
		tree[place] = fmt.Appendf(nil, "entry %d of %d", place, entries)
	}

	return tree
}

// proven is the proof of an entry of a tree, and the checkpoint of the tree.
func proven(tree [][]byte, place int) (sigstore.Proof, sigstore.Checkpoint) {
	root := rootOf(tree)

	return sigstore.Proof{Index: int64(place), Size: int64(len(tree)), Root: root, Hashes: pathTo(place, tree)},
		sigstore.Checkpoint{Size: uint64(len(tree)), Hash: root}
}

// Every entry of a tree is proven by its path: in trees of every shape up to
// 70 entries, which have a last entry at every depth and on either side.
func TestEveryEntryOfATreeIsProven(t *testing.T) {
	t.Parallel()

	for entries := 1; entries <= 70; entries++ {
		tree := grown(entries)

		for place, entry := range tree {
			proof, checkpoint := proven(tree, place)
			if !proof.Proves(entry, checkpoint) {
				t.Errorf("entry %d of %d is not proven", place, entries)
			}

			// The same path proves no other entry, and the entry at no other
			// place.
			if proof.Proves(tree[(place+1)%entries], checkpoint) && entries > 1 {
				t.Errorf("the path of entry %d of %d proves the next", place, entries)
			}

			for other := range tree {
				proof.Index = int64(other)
				if other != place && proof.Proves(entry, checkpoint) {
					t.Errorf("entry %d of %d is proven at %d", place, entries, other)
				}
			}
		}
	}
}

// A proof of another tree than the checkpoint's, of a place the tree has
// not, with a hash too many, too few or changed, proves nothing.
func TestWhatIsNoProofProvesNothing(t *testing.T) {
	t.Parallel()

	tree := grown(13)
	entry := tree[5]

	if proof, checkpoint := proven(tree, 5); !proof.Proves(entry, checkpoint) {
		t.Fatal("the entry is not proven before anything is changed")
	}

	if _, checkpoint := proven(tree, 5); (*sigstore.Proof)(nil).Proves(entry, checkpoint) {
		t.Error("the entry is proven by no proof")
	}

	pair := grown(2)

	for name, change := range map[string]func(proof *sigstore.Proof, checkpoint *sigstore.Checkpoint){
		"a checkpoint of a larger tree": func(_ *sigstore.Proof, checkpoint *sigstore.Checkpoint) {
			checkpoint.Size++
		},
		"a checkpoint of another root": func(_ *sigstore.Proof, checkpoint *sigstore.Checkpoint) {
			checkpoint.Hash = rootOf(grown(12))
		},
		"a proof of another root": func(proof *sigstore.Proof, _ *sigstore.Checkpoint) {
			proof.Root = rootOf(grown(12))
		},
		"a proof and a checkpoint of another root": func(proof *sigstore.Proof, checkpoint *sigstore.Checkpoint) {
			proof.Root = rootOf(grown(12))
			checkpoint.Hash = proof.Root
		},
		// One entry more would not show: the path to the entry is the same
		// in a tree of 14.
		"a proof and a checkpoint of a taller tree": func(proof *sigstore.Proof, checkpoint *sigstore.Checkpoint) {
			proof.Size = 17
			checkpoint.Size = 17
		},
		"a proof and a checkpoint of a smaller tree": func(proof *sigstore.Proof, checkpoint *sigstore.Checkpoint) {
			proof.Size = 6
			checkpoint.Size = 6
		},
		"a tree of nothing": func(proof *sigstore.Proof, checkpoint *sigstore.Checkpoint) {
			proof.Size, proof.Index, proof.Hashes = 0, 0, nil
			checkpoint.Size = 0
		},
		"a place after the last": func(proof *sigstore.Proof, _ *sigstore.Checkpoint) {
			proof.Index = 13
		},
		"a place before the first": func(proof *sigstore.Proof, _ *sigstore.Checkpoint) {
			proof.Index = -1
		},
		"a size below nothing": func(proof *sigstore.Proof, _ *sigstore.Checkpoint) {
			proof.Size = -13
		},
		"a hash changed": func(proof *sigstore.Proof, _ *sigstore.Checkpoint) {
			proof.Hashes[1] = slices.Clone(proof.Hashes[1])
			proof.Hashes[1][0] ^= 1
		},
		"a hash too few": func(proof *sigstore.Proof, _ *sigstore.Checkpoint) {
			proof.Hashes = proof.Hashes[:len(proof.Hashes)-1]
		},
		"a hash too many": func(proof *sigstore.Proof, _ *sigstore.Checkpoint) {
			proof.Hashes = append(slices.Clip(proof.Hashes), proof.Hashes[0])
		},
		"two hashes swapped": func(proof *sigstore.Proof, _ *sigstore.Checkpoint) {
			proof.Hashes = slices.Clone(proof.Hashes)
			proof.Hashes[0], proof.Hashes[1] = proof.Hashes[1], proof.Hashes[0]
		},
		"no hash": func(proof *sigstore.Proof, _ *sigstore.Checkpoint) {
			proof.Hashes = nil
		},
		"the root as the entry's own hash": func(proof *sigstore.Proof, checkpoint *sigstore.Checkpoint) {
			proof.Size, proof.Index, proof.Hashes = 1, 0, nil
			checkpoint.Size = 1
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			proof, checkpoint := proven(tree, 5)
			change(&proof, &checkpoint)

			if proof.Proves(entry, checkpoint) {
				t.Fatal("the entry is proven")
			}
		})
	}

	// What would be proven were a place or a size not held to the tree: the
	// root is made to be what the hashes lead to, as no log's is.
	others := [][]byte{leafHash([]byte("one")), leafHash([]byte("two")), leafHash([]byte("three"))}
	onTheLeft := func(hashes ...[]byte) []byte {
		hash := leafHash(entry)
		for _, other := range hashes {
			hash = nodeHash(other, hash)
		}

		return hash
	}
	onTheRight := func(count int) ([][]byte, []byte) {
		hash := leafHash(entry)
		hashes := make([][]byte, count)

		for level := range hashes {
			hashes[level] = others[level%len(others)]
			hash = nodeHash(hash, hashes[level])
		}

		return hashes, hash
	}
	endless, far := onTheRight(64)

	for name, made := range map[string]struct {
		proof sigstore.Proof
		size  uint64
	}{
		"a place after the last, whose hashes lead to the root": {
			sigstore.Proof{Index: 13, Size: 13, Hashes: others, Root: onTheLeft(others...)},
			13,
		},
		"a place before the first, whose hashes lead to the root": {
			sigstore.Proof{
				Index: -1, Size: 13, Hashes: append(slices.Clip(others), others[0]),
				Root: onTheLeft(append(slices.Clip(others), others[0])...),
			},
			13,
		},
		"a hash for a tree of one entry, that leads to the root": {
			sigstore.Proof{Index: 0, Size: 1, Hashes: others[:1], Root: onTheLeft(others[0])},
			1,
		},
		"a size below nothing, whose hashes lead to the root": {
			sigstore.Proof{Index: 0, Size: -1, Hashes: endless, Root: far},
			1<<64 - 1,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if made.proof.Proves(entry, sigstore.Checkpoint{Size: made.size, Hash: made.proof.Root}) {
				t.Fatal("the entry is proven")
			}
		})
	}

	// What two entries are hashed to, under the root, is no entry of a tree
	// of one: an entry is not hashed as two hashes are.
	t.Run("two hashes as an entry", func(t *testing.T) {
		t.Parallel()

		root := rootOf(pair)
		proof := sigstore.Proof{Index: 0, Size: 1, Root: root}
		under := slices.Concat(leafHash(pair[0]), leafHash(pair[1]))

		if proof.Proves(under, sigstore.Checkpoint{Size: 1, Hash: root}) {
			t.Fatal("what is under the root is proven as an entry")
		}
	})
}
