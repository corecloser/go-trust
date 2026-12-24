package conformance_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"math/rand/v2"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/sigstore/rekor-tiles/v2/pkg/note"
	tiles "github.com/sigstore/rekor-tiles/v2/pkg/verify"
	"github.com/sigstore/rekor/pkg/util"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore/pkg/signature"
	merkle "github.com/transparency-dev/merkle/proof"
	"github.com/transparency-dev/merkle/rfc6962"

	"go.farcloser.world/trust/internal/sigstore"
)

// proved is an entry of one of the suite's bundles that comes with a proof,
// and the log it names as each side has it of the trusted root of its case.
type proved struct {
	path   string
	entry  sigstore.Entry
	log    sigstore.Log
	theirs *root.TransparencyLog
}

// proofs is every such entry of the suite whose log both sides have.
func proofs(t *testing.T) []proved {
	t.Helper()

	var all []proved

	for _, path := range on(t, filepath.Join("testdata", "bundle-verify", "*", "bundle.sigstore.json")) {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}

		rawRoot := optional(t, filepath.Join(filepath.Dir(path), "trusted_root.json"), publicRoot)

		read, err := sigstore.ReadBundle(raw)
		trusted, rootErr := sigstore.ReadRoot(rawRoot)
		theirRoot, theirRootErr := root.NewTrustedRootFromJSON(rawRoot)

		if err != nil || rootErr != nil || theirRootErr != nil {
			continue
		}

		for _, entry := range read.Entries {
			at := slices.IndexFunc(
				trusted.Logs,
				func(log sigstore.Log) bool { return bytes.Equal(log.ID, entry.LogID) },
			)
			theirs := theirRoot.RekorLogs()[hex.EncodeToString(entry.LogID)]

			if entry.Proof != nil && at >= 0 && theirs != nil {
				all = append(all, proved{path: path, entry: entry, log: trusted.Logs[at], theirs: theirs})
			}
		}
	}

	return all
}

// altered is a checkpoint and what it is with one thing changed in it: each
// is read or refused, and the two sides are to agree on which.
func altered(signed string) map[string]string {
	text, under, _ := strings.Cut(signed, "\n\n")
	first, _, _ := strings.Cut(under, "\n")
	_, sized, _ := strings.Cut(signed, "\n")
	name, _, _ := strings.Cut(strings.TrimPrefix(first, "— "), " ")

	return map[string]string{
		"as it is":                    signed,
		"signed twice":                signed + first + "\n",
		"signed by another beside":    signed + "— witness.example AAAAAGFiY2RlZmdo\n",
		"signed by another before":    text + "\n\n— witness.example AAAAAGFiY2RlZmdo\n" + under,
		"signed under another name":   strings.Replace(signed, "— "+name+" ", "— another.example ", 1),
		"of a tree one larger":        strings.Replace(signed, "\n", "\n1", 1),
		"of a tree of another name":   "another.example\n" + sized,
		"with a line more of its own": text + "\nmore\n\n" + under,
		"with no line that ends it":   strings.TrimSuffix(signed, "\n"),
		"with no signature":           text + "\n\n",
		"with an empty line more":     text + "\n\n\n" + under,
	}
}

// The library and what sigstore-go reads a checkpoint with are given the
// checkpoint of every proof of the suite, and each with one thing changed:
// they agree on which are a checkpoint the log signed, as the first Rekor
// writes one and as the second does, and on what each says of its tree.
func TestACheckpointIsReadAsRekorReadsIt(t *testing.T) {
	t.Parallel()

	var first, second, refused int

	for _, each := range proofs(t) {
		verifier, err := signature.LoadVerifier(each.theirs.PublicKey, each.theirs.SignatureHashFunc)
		if err != nil {
			t.Fatal(err)
		}

		for change, signed := range altered(each.entry.Proof.Checkpoint) {
			where := each.path + ", " + change

			read, err := sigstore.ReadCheckpoint(each.log, signed)

			var theirs util.SignedCheckpoint

			theirErr := theirs.UnmarshalText([]byte(signed))
			held := theirErr == nil && theirs.Verify(verifier)

			switch {
			case (err == nil) != held:
				t.Errorf("%s: read with %v, and by rekor with %v, signed %v", where, err, theirErr, held)
			case err != nil:
				refused++
			case read.Origin != theirs.Origin || read.Size != theirs.Size || !bytes.Equal(read.Hash, theirs.Hash):
				t.Errorf("%s: read as %+v, and by rekor as %+v", where, read, theirs.Checkpoint)
			default:
				first++
			}

			read, err = sigstore.ReadNamedCheckpoint(each.log, signed)

			// What names the log is the host it is served at: with none,
			// rekor-tiles has nothing to verify under.
			served, urlErr := url.Parse(each.theirs.BaseURL)
			if urlErr != nil {
				t.Fatal(urlErr)
			}

			named, theirErr := note.NewNoteVerifier(served.Hostname(), verifier)
			if theirErr != nil {
				if err == nil {
					t.Errorf("%s: read as %+v, where rekor-tiles has no verifier: %v", where, read, theirErr)
				}

				refused++

				continue
			}

			tree, theirErr := tiles.VerifyCheckpoint(signed, named)

			switch {
			case (err == nil) != (theirErr == nil):
				t.Errorf("%s: read with %v, and by rekor-tiles with %v", where, err, theirErr)
			case err != nil || tree == nil:
				refused++
			case read.Origin != tree.Origin || read.Size != tree.Size || !bytes.Equal(read.Hash, tree.Hash):
				t.Errorf("%s: read as %+v, and by rekor-tiles as %+v", where, read, tree)
			default:
				second++
			}
		}
	}

	// Agreement over nothing read one way, or nothing refused, would show
	// nothing.
	if first < 20 || second < 5 || refused < 100 {
		t.Errorf(
			"%d read as of the first Rekor, %d as of the second, %d refused: too few to compare",
			first,
			second,
			refused,
		)
	}

	t.Logf("%d read as of the first Rekor, %d as of the second, %d refused", first, second, refused)
}

// The tree of RFC 6962 as the RFC states it, to have proofs of.

func treeRoot(entries [][]byte) []byte {
	if len(entries) == 1 {
		hash := sha256.Sum256(append([]byte{0}, entries[0]...))

		return hash[:]
	}

	half := 1
	for half*2 < len(entries) {
		half *= 2
	}

	hash := sha256.Sum256(slices.Concat([]byte{1}, treeRoot(entries[:half]), treeRoot(entries[half:])))

	return hash[:]
}

func treePath(place int, entries [][]byte) [][]byte {
	if len(entries) == 1 {
		return nil
	}

	half := 1
	for half*2 < len(entries) {
		half *= 2
	}

	if place < half {
		return append(treePath(place, entries[:half]), treeRoot(entries[half:]))
	}

	return append(treePath(place-half, entries[half:]), treeRoot(entries[:half]))
}

// sameProof tells whether a proof is held here as transparency-dev/merkle, which
// sigstore-go verifies with, holds it.
func sameProof(t *testing.T, where string, held sigstore.Proof, entry []byte) bool {
	t.Helper()

	ours := held.Proves(entry, sigstore.Checkpoint{Size: uint64(held.Size), Hash: held.Root})
	theirs := merkle.VerifyInclusion(
		rfc6962.DefaultHasher,
		uint64(held.Index),
		uint64(held.Size),
		rfc6962.DefaultHasher.HashLeaf(entry),
		held.Hashes,
		held.Root,
	)

	if ours != (theirs == nil) {
		t.Errorf("%s: proven %v, and by transparency-dev/merkle with %v", where, ours, theirs)
	}

	return ours
}

// The library and transparency-dev/merkle are given the proof of every
// entry of the suite, and proofs of entries of trees made here, each as it
// is and with one thing changed: they agree on which prove the entry.
func TestAProofIsHeldAsTheMerkleLibraryHoldsIt(t *testing.T) {
	t.Parallel()

	var proven, not int

	count := func(held bool) {
		if held {
			proven++
		} else {
			not++
		}
	}

	for _, each := range proofs(t) {
		count(sameProof(t, each.path, *each.entry.Proof, each.entry.Body))
	}

	random := rand.New(rand.NewPCG(1, 2))

	for size := 1; size <= 40; size++ {
		entries := make([][]byte, size)
		for place := range entries {
			entries[place] = []byte{byte(size), byte(place)}
		}

		top := treeRoot(entries)

		for place, entry := range entries {
			whole := sigstore.Proof{Index: int64(place), Size: int64(size), Root: top, Hashes: treePath(place, entries)}
			count(sameProof(t, "a tree made here", whole, entry))

			for range 6 {
				changed := whole
				changed.Hashes = slices.Clone(whole.Hashes)

				switch random.IntN(6) {
				case 0:
					changed.Index = int64(random.IntN(size + 2))
				case 1:
					changed.Size = int64(random.IntN(2*size) + 1)
				case 2:
					changed.Hashes = append(changed.Hashes, top)
				case 3:
					changed.Hashes = changed.Hashes[:len(changed.Hashes)/2]
				case 4:
					changed.Root = entries[0]
				default:
					entry = entries[random.IntN(size)]
				}

				count(sameProof(t, "a tree made here, changed", changed, entry))
			}
		}
	}

	if proven < 800 || not < 800 {
		t.Errorf("%d proven and %d not: too few to compare", proven, not)
	}

	t.Logf("%d proofs proven, %d not", proven, not)
}
