package sigstore

import (
	"bytes"
	"crypto/sha256"
)

// What a tree hashes an entry and two hashes with, each before the other
// (RFC 6962): what is hashed as one is never what is hashed as the other.
const (
	leafPrefix = 0
	nodePrefix = 1
)

// Proves tells whether the proof shows an entry in the tree a checkpoint is
// of: the proof is for that tree, by its size and the hash at its root, and
// its hashes lead from the entry's own to that hash, at the place the proof
// says the entry has (RFC 6962). The entry is given whole, as the log holds
// it. No proof proves nothing.
func (p *Proof) Proves(entry []byte, tree Checkpoint) bool {
	if p == nil || p.Size < 0 {
		return false
	}

	// A place below zero is one after the last, as any size has it.
	place, size := uint64(p.Index), uint64(p.Size) // #nosec G115 -- as said, and the size is not below zero.
	if size != tree.Size || place >= size || !bytes.Equal(p.Root, tree.Hash) {
		return false
	}

	// The place of the last entry: with the entry's own, what tells at each
	// level up which side the path is on.
	last := size - 1

	hash := hashed(leafPrefix, entry)

	for _, other := range p.Hashes {
		if last == 0 {
			return false
		}

		if place&1 == 1 || place == last {
			hash = hashed(nodePrefix, other, hash)

			// The last of a level with nothing to its right goes up as it
			// is, to the first level it has something to its left at. There
			// is one: it is the last, which is not the first here.
			for place&1 == 0 {
				place >>= 1
				last >>= 1
			}
		} else {
			hash = hashed(nodePrefix, hash, other)
		}

		place >>= 1
		last >>= 1
	}

	return last == 0 && bytes.Equal(hash, tree.Hash)
}

// hashed is the hash a tree has for an entry, or for two hashes under one.
func hashed(prefix byte, parts ...[]byte) []byte {
	hash := sha256.New()
	hash.Write([]byte{prefix})

	for _, part := range parts {
		hash.Write(part)
	}

	return hash.Sum(nil)
}
