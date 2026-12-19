package minisign

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
)

// SLH-DSA-SHA2-128s, verification only, as FIPS 205 defines it (algorithms 4,
// 8, 11, 13, 17, 20 and 24; the SHA-2 functions of section 11.2.1 for security
// category 1). It is here because the standard library has none.
//
// Nothing is secret in a verification, so nothing is constant-time.
const (
	slhN = 16 // bytes of a hash value
	slhH = 63 // height of the hypertree
	slhD = 7  // layers
	slhA = 12 // height of a FORS tree
	slhK = 14 // FORS trees
	slhM = 30 // bytes of the message digest

	slhTreeHeight = slhH / slhD // h'
	slhW          = 16          // the Winternitz parameter, lg_w = 4
	slhLen1       = 2 * slhN
	slhLen2       = 3
	slhLen        = slhLen1 + slhLen2

	slhPublicKeySize = 2 * slhN
	slhSignatureSize = slhN * (1 + slhK*(1+slhA) + slhH + slhD*slhLen)

	slhForsSize = slhK * (1 + slhA) * slhN
	slhXMSSSize = (slhTreeHeight + slhLen) * slhN
)

// Address types.
const (
	slhWotsHash  = 0
	slhWotsPK    = 1
	slhTree      = 2
	slhForsTree  = 3
	slhForsRoots = 4
)

// slhAddress is an ADRS: layer (4 bytes), tree (12), type (4), then three words
// whose meaning the type gives.
type slhAddress [32]byte

func (a *slhAddress) setLayer(layer uint32) { binary.BigEndian.PutUint32(a[0:], layer) }

func (a *slhAddress) setTree(tree uint64) {
	binary.BigEndian.PutUint32(a[4:], 0)
	binary.BigEndian.PutUint64(a[8:], tree)
}

func (a *slhAddress) setTypeAndClear(kind uint32) {
	binary.BigEndian.PutUint32(a[16:], kind)
	clear(a[20:])
}

func (a *slhAddress) setKeyPair(pair uint32) { binary.BigEndian.PutUint32(a[20:], pair) }
func (a *slhAddress) keyPair() uint32        { return binary.BigEndian.Uint32(a[20:]) }

// The second word is a chain's number or a tree's height; the third, a
// position in a chain or an index in a tree.
func (a *slhAddress) setSecond(value uint32) { binary.BigEndian.PutUint32(a[24:], value) }
func (a *slhAddress) setThird(value uint32)  { binary.BigEndian.PutUint32(a[28:], value) }
func (a *slhAddress) third() uint32          { return binary.BigEndian.Uint32(a[28:]) }

// slhHash is F, H and T_l alike for this parameter set: SHA-256 of the seed
// padded to a block, the address compressed to 22 bytes, and the message, cut
// to n bytes.
func slhHash(seed []byte, address *slhAddress, message ...[]byte) []byte {
	var padded [64]byte

	copy(padded[:], seed)

	hashed := sha256.New()
	hashed.Write(padded[:])
	// The compressed address: a byte of layer, eight of tree, one of type, and
	// the three words.
	hashed.Write(address[3:4])
	hashed.Write(address[8:16])
	hashed.Write(address[19:20])
	hashed.Write(address[20:32])

	for _, part := range message {
		hashed.Write(part)
	}

	return hashed.Sum(nil)[:slhN]
}

// slhMessageHash is H_msg: MGF1 with SHA-256 over R, the seed and a digest of
// everything, m bytes of it. One block of the mask is enough: m is under 32.
func slhMessageHash(randomizer, seed, root, message []byte) []byte {
	inner := sha256.New()
	inner.Write(randomizer)
	inner.Write(seed)
	inner.Write(root)
	inner.Write(message)

	outer := sha256.New()
	outer.Write(randomizer)
	outer.Write(seed)
	outer.Write(inner.Sum(nil))
	outer.Write([]byte{0, 0, 0, 0})

	return outer.Sum(nil)[:slhM]
}

// slhBase2b reads count values, each width bits wide, from the start of
// content, most significant first.
func slhBase2b(content []byte, width, count int) []uint32 {
	var (
		values          = make([]uint32, count)
		offset, pending int
		total           uint32
	)

	for index := range values {
		for pending < width {
			total = total<<8 | uint32(content[offset])
			offset++
			pending += 8
		}

		pending -= width
		values[index] = (total >> pending) & (1<<width - 1)
	}

	return values
}

// slhVerify reports whether signature is the key's signature of message under
// a context, as slh_verify does: pure, not pre-hashed.
func slhVerify(public, message, context, signature []byte) bool {
	if len(public) != slhPublicKeySize || len(signature) != slhSignatureSize || len(context) > 255 {
		return false
	}

	seed, root := public[:slhN], public[slhN:]
	randomizer, fors, hypertree := signature[:slhN], signature[slhN:slhN+slhForsSize], signature[slhN+slhForsSize:]

	// #nosec G115 -- a context longer than a byte counts is refused above.
	wrapped := append([]byte{0, byte(len(context))}, context...)
	digest := slhMessageHash(randomizer, seed, root, append(wrapped, message...))

	const (
		digestBytes = (slhK*slhA + 7) / 8
		treeBytes   = (slhH - slhTreeHeight + 7) / 8
		leafBytes   = (slhTreeHeight + 7) / 8
	)

	var tree, leaf uint64

	for _, each := range digest[digestBytes : digestBytes+treeBytes] {
		tree = tree<<8 | uint64(each)
	}

	for _, each := range digest[digestBytes+treeBytes : digestBytes+treeBytes+leafBytes] {
		leaf = leaf<<8 | uint64(each)
	}

	tree &= 1<<(slhH-slhTreeHeight) - 1
	leaf &= 1<<slhTreeHeight - 1

	var address slhAddress

	address.setTree(tree)
	address.setTypeAndClear(slhForsTree)
	address.setKeyPair(uint32(leaf))

	node := slhForsPublicKey(fors, digest[:digestBytes], seed, &address)

	// The hypertree: each layer's tree signs the root of the one below.
	for layer := range uint32(slhD) {
		address = slhAddress{}
		address.setLayer(layer)
		address.setTree(tree)

		node = slhXMSSRoot(uint32(leaf), hypertree[:slhXMSSSize], node, seed, &address)
		hypertree = hypertree[slhXMSSSize:]

		leaf = tree & (1<<slhTreeHeight - 1)
		tree >>= slhTreeHeight
	}

	return bytes.Equal(node, root)
}

// slhForsPublicKey is fors_pkFromSig: the public key a FORS signature of a
// digest leads to.
func slhForsPublicKey(signature, digest, seed []byte, address *slhAddress) []byte {
	indices := slhBase2b(digest, slhA, slhK)
	roots := make([][]byte, 0, slhK)

	for tree, index := range indices {
		part := signature[tree*(1+slhA)*slhN:]

		address.setSecond(0)
		address.setThird(uint32(tree)<<slhA + index)

		node := slhHash(seed, address, part[:slhN])

		roots = append(roots, slhClimb(node, index, part[slhN:(1+slhA)*slhN], slhA, seed, address))
	}

	keys := *address
	keys.setTypeAndClear(slhForsRoots)
	keys.setKeyPair(address.keyPair())

	return slhHash(seed, &keys, roots...)
}

// slhClimb walks a node up a Merkle tree by its authentication path: at each
// height the node is the left child when its index there is even.
func slhClimb(node []byte, index uint32, path []byte, height int, seed []byte, address *slhAddress) []byte {
	for level := range height {
		sibling := path[level*slhN : (level+1)*slhN]

		address.setSecond(uint32(level + 1))

		if (index>>level)&1 == 0 {
			address.setThird(address.third() / 2)
			node = slhHash(seed, address, node, sibling)
		} else {
			address.setThird((address.third() - 1) / 2)
			node = slhHash(seed, address, sibling, node)
		}
	}

	return node
}

// slhXMSSRoot is xmss_pkFromSig: the root an XMSS signature of a message leads
// to, from the leaf with an index.
func slhXMSSRoot(index uint32, signature, message, seed []byte, address *slhAddress) []byte {
	address.setTypeAndClear(slhWotsHash)
	address.setKeyPair(index)

	node := slhWotsPublicKey(signature[:slhLen*slhN], message, seed, address)

	address.setTypeAndClear(slhTree)
	address.setThird(index)

	return slhClimb(node, index, signature[slhLen*slhN:], slhTreeHeight, seed, address)
}

// slhWotsPublicKey is wots_pkFromSig: the public key a one-time signature of a
// message leads to.
func slhWotsPublicKey(signature, message, seed []byte, address *slhAddress) []byte {
	digits := slhBase2b(message, 4, slhLen1)

	var checksum uint32

	for _, digit := range digits {
		checksum += slhW - 1 - digit
	}

	// Three digits of four bits, left-aligned in two bytes.
	checksum <<= 4
	digits = append(digits, slhBase2b([]byte{byte(checksum >> 8), byte(checksum)}, 4, slhLen2)...)

	ends := make([][]byte, 0, slhLen)

	for chain, digit := range digits {
		address.setSecond(uint32(chain))

		value := signature[chain*slhN : (chain+1)*slhN]

		for step := digit; step < slhW-1; step++ {
			address.setThird(step)
			value = slhHash(seed, address, value)
		}

		ends = append(ends, value)
	}

	keys := *address
	keys.setTypeAndClear(slhWotsPK)
	keys.setKeyPair(address.keyPair())

	return slhHash(seed, &keys, ends...)
}
