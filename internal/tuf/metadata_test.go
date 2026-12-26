package tuf_test

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"maps"
	"strings"
	"testing"
	"time"

	wire "go.farcloser.world/trust/internal/tuf"
	"go.farcloser.world/trust/internal/tuf/tuftest"
)

func expires() time.Time { return time.Date(2001, time.January, 2, 0, 0, 0, 0, time.UTC) }

// rootOf is what a root signs, at a version, every role of it held by one
// signature of one key.
func rootOf(version int64, key *tuftest.Key) map[string]any {
	roles := map[string]any{}
	for _, role := range []string{wire.RootRole, wire.TimestampRole, wire.SnapshotRole, wire.TargetsRole} {
		roles[role] = tuftest.Role(key)
	}

	return tuftest.Signed(wire.RootRole, version, expires(), map[string]any{
		"consistent_snapshot": true,
		"keys":                map[string]any{key.ID: key.Listed},
		"roles":               roles,
	})
}

// with is signed with some of its members replaced, and those given nil
// taken out.
func with(signed, replaced map[string]any) map[string]any {
	changed := maps.Clone(signed)

	for name, value := range replaced {
		if value == nil {
			delete(changed, name)

			continue
		}

		changed[name] = value
	}

	return changed
}

// object is a member of what is signed that is an object.
func object(t *testing.T, member any) map[string]any {
	t.Helper()

	members, is := member.(map[string]any)
	if !is {
		t.Fatalf("%T is no object", member)
	}

	return members
}

// public is a key as metadata writes it.
func public(t *testing.T, key *tuftest.Key) string {
	t.Helper()

	written, is := object(t, key.Listed["keyval"])["public"].(string)
	if !is {
		t.Fatal("a key that is no text")
	}

	return written
}

func readRoot(t *testing.T, key *tuftest.Key) *wire.Root {
	t.Helper()

	root, err := wire.ReadRoot(tuftest.Sign(t, rootOf(1, key), key))
	if err != nil {
		t.Fatal(err)
	}

	return root
}

// TestARootIsSignedByEveryKindOfKey: and what such a root says of a role
// holds for what the role signs, and for nothing else.
func TestARootIsSignedByEveryKindOfKey(t *testing.T) {
	t.Parallel()

	for name, kind := range map[string]tuftest.Kind{
		"an Ed25519 key": tuftest.Ed25519, "an ECDSA key on P-256": tuftest.P256,
		"an ECDSA key on P-384": tuftest.P384, "an RSA key": tuftest.RSA,
		"an ML-DSA-44 key": tuftest.MLDSA44, "an ML-DSA-65 key": tuftest.MLDSA65,
		"an ML-DSA-87 key": tuftest.MLDSA87,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			key, another := tuftest.NewKey(t, kind), tuftest.NewKey(t, kind)
			root := readRoot(t, key)

			if root.Version != 1 || !root.Expires.Equal(expires()) || !root.Consistent {
				t.Errorf("version %d, expires %s, consistent %t", root.Version, root.Expires, root.Consistent)
			}

			meta := map[string]any{"meta": map[string]any{"snapshot.json": map[string]any{"version": 1}}}
			signed := tuftest.Signed(wire.TimestampRole, 1, expires(), meta)

			timestamp, err := wire.ReadTimestamp(tuftest.Sign(t, signed, key))
			if err != nil {
				t.Fatal(err)
			}

			if err = root.Verify(wire.TimestampRole, &timestamp.Signed); err != nil {
				t.Errorf("signed by the role's key: %v", err)
			}

			for how, document := range map[string][]byte{
				"signed by another key": tuftest.Sign(t, signed, another),
				"signed by nobody":      tuftest.Sign(t, signed),
				"altered since": bytes.Replace(
					tuftest.Sign(t, signed, key), []byte(`"version":1`), []byte(`"version":2`), 1,
				),
				"a member added since": bytes.Replace(
					tuftest.Sign(t, signed, key), []byte(`"_type"`), []byte(`"added":1,"_type"`), 1,
				),
			} {
				timestamp, err = wire.ReadTimestamp(document)
				if err != nil {
					t.Fatalf("%s: %v", how, err)
				}

				if err = root.Verify(wire.TimestampRole, &timestamp.Signed); !errors.Is(err, wire.ErrSignature) {
					t.Errorf("%s: %v, want ErrSignature", how, err)
				}
			}
		})
	}
}

// TestWhatIsNotReadIsSignedAllTheSame: a member this package knows nothing
// of is under the signature.
func TestWhatIsNotReadIsSignedAllTheSame(t *testing.T) {
	t.Parallel()

	key := tuftest.NewKey(t, tuftest.Ed25519)
	document := tuftest.Sign(t, with(rootOf(1, key), map[string]any{"x-of-the-writer": "as signed"}), key)

	if _, err := wire.ReadRoot(document); err != nil {
		t.Fatal(err)
	}

	altered := bytes.Replace(document, []byte("as signed"), []byte("as served"), 1)
	if _, err := wire.ReadRoot(altered); !errors.Is(err, wire.ErrSignature) {
		t.Errorf("a member not read, altered: %v, want ErrSignature", err)
	}
}

func TestARootThatIsNoneIsRefused(t *testing.T) {
	t.Parallel()

	key, another := tuftest.NewKey(t, tuftest.Ed25519), tuftest.NewKey(t, tuftest.Ed25519)
	good := rootOf(1, key)

	rolesWith := func(role string, value any) map[string]any {
		return with(good, map[string]any{"roles": with(object(t, good["roles"]), map[string]any{role: value})})
	}

	for name, root := range map[string]struct {
		document []byte
		want     error
	}{
		"another kind": {tuftest.Sign(t, with(good, map[string]any{"_type": "targets"}), key), wire.ErrMetadata},
		"no kind":      {tuftest.Sign(t, with(good, map[string]any{"_type": nil}), key), wire.ErrMetadata},
		"another specification": {
			tuftest.Sign(t, with(good, map[string]any{"spec_version": "2.0.0"}), key), wire.ErrMetadata,
		},
		"no specification": {tuftest.Sign(t, with(good, map[string]any{"spec_version": nil}), key), wire.ErrMetadata},
		"the version 0":    {tuftest.Sign(t, with(good, map[string]any{"version": 0}), key), wire.ErrMetadata},
		"a version below":  {tuftest.Sign(t, with(good, map[string]any{"version": -1}), key), wire.ErrMetadata},
		"a version that is no integer": {
			tuftest.Sign(t, with(good, map[string]any{"version": "1"}), key), wire.ErrMetadata,
		},
		"no version": {tuftest.Sign(t, with(good, map[string]any{"version": nil}), key), wire.ErrMetadata},
		"no expiry":  {tuftest.Sign(t, with(good, map[string]any{"expires": nil}), key), wire.ErrMetadata},
		"an expiry that is no time": {
			tuftest.Sign(t, with(good, map[string]any{"expires": "tomorrow"}), key), wire.ErrMetadata,
		},
		"no timestamp role": {tuftest.Sign(t, rolesWith(wire.TimestampRole, nil), key), wire.ErrMetadata},
		"no snapshot role":  {tuftest.Sign(t, rolesWith(wire.SnapshotRole, nil), key), wire.ErrMetadata},
		"no targets role":   {tuftest.Sign(t, rolesWith(wire.TargetsRole, nil), key), wire.ErrMetadata},
		"no root role":      {tuftest.Sign(t, rolesWith(wire.RootRole, nil), key), wire.ErrMetadata},
		"a root role that requires nothing": {
			tuftest.Sign(t, rolesWith(wire.RootRole, map[string]any{"keyids": []string{key.ID}, "threshold": 0}), key),
			wire.ErrMetadata,
		},
		"signed by nobody":      {tuftest.Sign(t, good), wire.ErrSignature},
		"signed by another key": {tuftest.Sign(t, good, another), wire.ErrSignature},
		"two signatures by one key": {
			bytes.Replace(tuftest.Sign(t, good, key), []byte(`"signatures":[`),
				[]byte(`"signatures":[{"keyid":"`+key.ID+`","sig":""},`), 1),
			wire.ErrMetadata,
		},
		"a signature that is no hexadecimal": {
			bytes.Replace(tuftest.Sign(t, good, key), []byte(`"sig":"`), []byte(`"sig":"zz`), 1), wire.ErrMetadata,
		},
		"a member written twice": {
			bytes.Replace(tuftest.Sign(t, good, key), []byte(`"version":1`), []byte(`"version":1,"version":1`), 1),
			wire.ErrMetadata,
		},
		"a number with a fraction": {
			bytes.Replace(tuftest.Sign(t, with(good, map[string]any{"x-of-the-writer": 15}), key),
				[]byte(`"x-of-the-writer":15`), []byte(`"x-of-the-writer":1.5`), 1),
			wire.ErrMetadata,
		},
		"something after it": {append(tuftest.Sign(t, good, key), "{}"...), wire.ErrMetadata},
		"cut short":          {tuftest.Sign(t, good, key)[:100], wire.ErrMetadata},
		"what is signed, alone": {
			[]byte(`{"_type":"root","spec_version":"1.0","version":1,"expires":"2030-01-01T00:00:00Z"}`), wire.ErrMetadata,
		},
		"no metadata": {[]byte("<html>"), wire.ErrMetadata},
		"an object":   {[]byte("{}"), wire.ErrMetadata},
		"nothing":     {nil, wire.ErrMetadata},
	} {
		if read, err := wire.ReadRoot(root.document); !errors.Is(err, root.want) || read != nil {
			t.Errorf("%s: %v, want %v and no root", name, err, root.want)
		}
	}

	// A key listed with no signature has not signed yet, and is no fault.
	unsigned := bytes.Replace(tuftest.Sign(t, good, key), []byte(`"signatures":[`),
		[]byte(`"signatures":[{"keyid":"`+another.ID+`","sig":""},`), 1)
	if _, err := wire.ReadRoot(unsigned); err != nil {
		t.Errorf("a key listed with no signature: %v", err)
	}
}

// TestARoleIsSignedByAsManyKeysAsItRequires: each a different key, whatever
// ID it is listed under, and a key that is none signs nothing.
func TestARoleIsSignedByAsManyKeysAsItRequires(t *testing.T) {
	t.Parallel()

	first, second := tuftest.NewKey(t, tuftest.Ed25519), tuftest.NewKey(t, tuftest.P256)
	larger := tuftest.NewKey(t, tuftest.P384)
	lattice := tuftest.NewKey(t, tuftest.MLDSA65)

	// second, listed again under another ID.
	alias := *second
	alias.ID = strings.Repeat("a", 2*sha256.Size)

	listed := func(key *tuftest.Key, kind, scheme, public any) map[string]any {
		changed := maps.Clone(key.Listed)
		value := object(t, changed["keyval"])

		if kind != nil {
			changed["keytype"] = kind
		}

		if scheme != nil {
			changed["scheme"] = scheme
		}

		if public != nil {
			changed["keyval"] = with(value, map[string]any{"public": public})
		}

		return changed
	}

	pem, hexadecimal := public(t, second), public(t, first)

	for name, role := range map[string]struct {
		keys      map[string]any
		ids       []string
		threshold int
		signers   []*tuftest.Key
		want      error
	}{
		"two of two": {
			map[string]any{first.ID: first.Listed, second.ID: second.Listed},
			[]string{first.ID, second.ID},
			2,
			[]*tuftest.Key{first, second},
			nil,
		},
		"one of two, where two are required": {
			map[string]any{first.ID: first.Listed, second.ID: second.Listed},
			[]string{first.ID, second.ID},
			2,
			[]*tuftest.Key{first},
			wire.ErrSignature,
		},
		"one of two, where one is required": {
			map[string]any{first.ID: first.Listed, second.ID: second.Listed},
			[]string{first.ID, second.ID},
			1,
			[]*tuftest.Key{second},
			nil,
		},
		"one key under two IDs, where two are required": {
			map[string]any{second.ID: second.Listed, alias.ID: second.Listed},
			[]string{second.ID, alias.ID},
			2,
			[]*tuftest.Key{second, &alias},
			wire.ErrSignature,
		},
		"an ID listed twice, where two are required": {
			map[string]any{first.ID: first.Listed},
			[]string{first.ID, first.ID},
			2,
			[]*tuftest.Key{first},
			wire.ErrSignature,
		},
		"a key the role does not list": {
			map[string]any{first.ID: first.Listed, second.ID: second.Listed},
			[]string{first.ID},
			1,
			[]*tuftest.Key{second},
			wire.ErrSignature,
		},
		"a key that is not listed": {
			map[string]any{}, []string{first.ID}, 1, []*tuftest.Key{first}, wire.ErrSignature,
		},
		"a key of a kind that is not read": {
			map[string]any{first.ID: listed(first, "slh-dsa", "slh-dsa-sha2-128s", nil)},
			[]string{first.ID},
			1,
			[]*tuftest.Key{first},
			wire.ErrSignature,
		},
		"an Ed25519 key listed as an ML-DSA one": {
			map[string]any{first.ID: listed(first, "ml-dsa", "ml-dsa-65/1", nil)},
			[]string{first.ID},
			1,
			[]*tuftest.Key{first},
			wire.ErrSignature,
		},
		"an ML-DSA-65 key under the scheme of ML-DSA-44": {
			map[string]any{lattice.ID: listed(lattice, nil, "ml-dsa-44/1", nil)},
			[]string{lattice.ID},
			1,
			[]*tuftest.Key{lattice},
			wire.ErrSignature,
		},
		"an ML-DSA key under a version there is not": {
			map[string]any{lattice.ID: listed(lattice, nil, "ml-dsa-65/2", nil)},
			[]string{lattice.ID},
			1,
			[]*tuftest.Key{lattice},
			wire.ErrSignature,
		},
		"an ML-DSA key under a version written with a zero before it": {
			map[string]any{lattice.ID: listed(lattice, nil, "ml-dsa-65/01", nil)},
			[]string{lattice.ID},
			1,
			[]*tuftest.Key{lattice},
			wire.ErrSignature,
		},
		"an ML-DSA key under a scheme of no version": {
			map[string]any{lattice.ID: listed(lattice, nil, "ml-dsa-65", nil)},
			[]string{lattice.ID},
			1,
			[]*tuftest.Key{lattice},
			wire.ErrSignature,
		},
		"an ML-DSA key and an Ed25519 one, where two are required": {
			map[string]any{first.ID: first.Listed, lattice.ID: lattice.Listed},
			[]string{first.ID, lattice.ID},
			2,
			[]*tuftest.Key{first, lattice},
			nil,
		},
		"a key under a scheme that is not its kind's": {
			map[string]any{first.ID: listed(first, nil, "rsassa-pss-sha256", nil)},
			[]string{first.ID},
			1,
			[]*tuftest.Key{first},
			wire.ErrSignature,
		},
		"an Ed25519 key cut short": {
			map[string]any{first.ID: listed(first, nil, nil, hexadecimal[:len(hexadecimal)-2])},
			[]string{first.ID},
			1,
			[]*tuftest.Key{first},
			wire.ErrSignature,
		},
		"an Ed25519 key that is no hexadecimal": {
			map[string]any{first.ID: listed(first, nil, nil, "zz"+hexadecimal[2:])},
			[]string{first.ID},
			1,
			[]*tuftest.Key{first},
			wire.ErrSignature,
		},
		"a P-384 key under the scheme of P-256": {
			map[string]any{larger.ID: listed(larger, nil, "ecdsa-sha2-nistp256", nil)},
			[]string{larger.ID},
			1,
			[]*tuftest.Key{larger},
			wire.ErrSignature,
		},
		"a P-256 key under the scheme of P-384": {
			map[string]any{second.ID: listed(second, nil, "ecdsa-sha2-nistp384", nil)},
			[]string{second.ID},
			1,
			[]*tuftest.Key{second},
			wire.ErrSignature,
		},
		"an ECDSA key under the type earlier writers gave it": {
			map[string]any{second.ID: listed(second, "ecdsa-sha2-nistp256", nil, nil)},
			[]string{second.ID},
			1,
			[]*tuftest.Key{second},
			nil,
		},
		"an ECDSA key listed as an RSA one": {
			map[string]any{second.ID: listed(second, "rsa", "rsassa-pss-sha256", nil)},
			[]string{second.ID},
			1,
			[]*tuftest.Key{second},
			wire.ErrSignature,
		},
		"a key with something after it": {
			map[string]any{second.ID: listed(second, nil, nil, pem+"more")},
			[]string{second.ID},
			1,
			[]*tuftest.Key{second},
			wire.ErrSignature,
		},
		"a key in a block of another name": {
			map[string]any{second.ID: listed(second, nil, nil, strings.ReplaceAll(pem, "PUBLIC KEY", "EC PUBLIC KEY"))},
			[]string{second.ID},
			1,
			[]*tuftest.Key{second},
			wire.ErrSignature,
		},
		"a key that is no PEM": {
			map[string]any{second.ID: listed(second, nil, nil, "MFkw")},
			[]string{second.ID},
			1,
			[]*tuftest.Key{second},
			wire.ErrSignature,
		},
		"a role that requires nothing": {
			map[string]any{first.ID: first.Listed}, []string{first.ID}, 0, []*tuftest.Key{first}, wire.ErrMetadata,
		},
		"a role that requires less than nothing": {
			map[string]any{first.ID: first.Listed}, []string{first.ID}, -1, []*tuftest.Key{first}, wire.ErrMetadata,
		},
	} {
		good := rootOf(1, first)
		roles := object(t, good["roles"])

		// The root is first's alone, and the role tried is its timestamp's.
		keys := maps.Clone(role.keys)
		keys["the root's"] = first.Listed
		rootRole := map[string]any{"keyids": []string{"the root's"}, "threshold": 1}

		signed := with(good, map[string]any{
			"keys": keys,
			"roles": with(roles, map[string]any{
				wire.RootRole:      rootRole,
				wire.TimestampRole: map[string]any{"keyids": role.ids, "threshold": role.threshold},
			}),
		})

		byRoot := *first
		byRoot.ID = "the root's"

		root, err := wire.ReadRoot(tuftest.Sign(t, signed, &byRoot))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}

		timestamp, err := wire.ReadTimestamp(tuftest.Sign(t,
			tuftest.Signed(wire.TimestampRole, 1, expires(), map[string]any{
				"meta": map[string]any{"snapshot.json": map[string]any{"version": 1}},
			}), role.signers...))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}

		if err = root.Verify(wire.TimestampRole, &timestamp.Signed); !errors.Is(err, role.want) {
			t.Errorf("%s: %v, want %v", name, err, role.want)
		}
	}
}

// TestARootFollowsTheOneBeforeIt: by one version, signed as that one
// requires and as it requires itself.
func TestARootFollowsTheOneBeforeIt(t *testing.T) {
	t.Parallel()

	before, after := tuftest.NewKey(t, tuftest.Ed25519), tuftest.NewKey(t, tuftest.Ed25519)
	root := readRoot(t, before)

	next, err := root.Next(tuftest.Sign(t, rootOf(2, after), before, after))
	if err != nil || next.Version != 2 {
		t.Fatalf("the root after it: %v", err)
	}

	// What a root requires of itself is read of one the root before it has
	// signed, and of no other.
	lax := rootOf(2, after)
	object(t, lax["roles"])[wire.RootRole] = with(tuftest.Role(after), map[string]any{"threshold": 0})

	for name, follows := range map[string]struct {
		document []byte
		want     error
	}{
		"signed as it requires itself only":                             {tuftest.Sign(t, rootOf(2, after), after), wire.ErrSignature},
		"not signed as the one before, and requiring nothing of itself": {tuftest.Sign(t, lax, after), wire.ErrSignature},
		"signed as the one before, and requiring nothing of itself":     {tuftest.Sign(t, lax, before), wire.ErrMetadata},
		"signed as the one before only":                                 {tuftest.Sign(t, rootOf(2, after), before), wire.ErrSignature},
		"two versions further":                                          {tuftest.Sign(t, rootOf(3, after), before, after), wire.ErrOrder},
		"the same version":                                              {tuftest.Sign(t, rootOf(1, before), before), wire.ErrOrder},
		"what is no root":                                               {[]byte("{}"), wire.ErrMetadata},
		"a root of its own keys, not signed":                            {tuftest.Sign(t, rootOf(2, before)), wire.ErrSignature},
	} {
		if next, err = root.Next(follows.document); !errors.Is(err, follows.want) || next != nil {
			t.Errorf("%s: %v, want %v and no root", name, err, follows.want)
		}
	}

	if err = root.Verify("another", &root.Signed); !errors.Is(err, wire.ErrMetadata) {
		t.Errorf("a role the root does not have: %v, want ErrMetadata", err)
	}
}

func TestMetadataExpiresAfterItsTime(t *testing.T) {
	t.Parallel()

	root := readRoot(t, tuftest.NewKey(t, tuftest.Ed25519))

	for when, expired := range map[time.Time]bool{
		expires().Add(-time.Second): false,
		expires():                   false,
		expires().Add(1):            true,
	} {
		if root.Expired(when) != expired {
			t.Errorf("at %s: expired %t, want %t", when, !expired, expired)
		}
	}
}

func meta(files map[string]any) map[string]any { return map[string]any{"meta": files} }

func named(version int64) map[string]any { return map[string]any{"version": version} }

func TestATimestampNamesTheSnapshot(t *testing.T) {
	t.Parallel()

	key := tuftest.NewKey(t, tuftest.Ed25519)

	read := func(version, snapshot int64) *wire.Timestamp {
		timestamp, err := wire.ReadTimestamp(tuftest.Sign(t, tuftest.Signed(wire.TimestampRole, version, expires(),
			meta(map[string]any{"snapshot.json": named(snapshot)})), key))
		if err != nil {
			t.Fatal(err)
		}

		return timestamp
	}

	if got := read(3, 7); got.Version != 3 || got.Snapshot.Version != 7 || got.Snapshot.Length != 0 {
		t.Errorf("the timestamp 3, of the snapshot 7: read as %d, of %+v", got.Version, got.Snapshot)
	}

	for name, order := range map[string]struct {
		after, before *wire.Timestamp
		want          error
	}{
		"newer":                          {read(4, 7), read(3, 7), nil},
		"newer, of a newer snapshot":     {read(4, 8), read(3, 7), nil},
		"the same":                       {read(3, 7), read(3, 7), nil},
		"older":                          {read(2, 7), read(3, 7), wire.ErrOrder},
		"newer, of an older snapshot":    {read(4, 6), read(3, 7), wire.ErrOrder},
		"the same, of an older snapshot": {read(3, 6), read(3, 7), wire.ErrOrder},
	} {
		if err := order.after.After(order.before); !errors.Is(err, order.want) {
			t.Errorf("%s: %v, want %v", name, err, order.want)
		}
	}

	for name, signed := range map[string]map[string]any{
		"no snapshot":              meta(map[string]any{"targets.json": named(1)}),
		"nothing named":            {},
		"a snapshot 0":             meta(map[string]any{"snapshot.json": named(0)}),
		"a snapshot of no version": meta(map[string]any{"snapshot.json": map[string]any{"length": 10}}),
		"a length below nothing":   meta(map[string]any{"snapshot.json": map[string]any{"version": 1, "length": -1}}),
	} {
		document := tuftest.Sign(t, tuftest.Signed(wire.TimestampRole, 1, expires(), signed), key)
		if got, err := wire.ReadTimestamp(document); !errors.Is(err, wire.ErrMetadata) || got != nil {
			t.Errorf("%s: %v, want ErrMetadata", name, err)
		}
	}

	if _, err := wire.ReadTimestamp(tuftest.Sign(t, rootOf(1, key), key)); !errors.Is(err, wire.ErrMetadata) {
		t.Errorf("a root read as a timestamp: %v, want ErrMetadata", err)
	}
}

func TestASnapshotNamesTheTargetsOfEveryRole(t *testing.T) {
	t.Parallel()

	key := tuftest.NewKey(t, tuftest.Ed25519)

	read := func(files map[string]any) *wire.Snapshot {
		snapshot, err := wire.ReadSnapshot(
			tuftest.Sign(t, tuftest.Signed(wire.SnapshotRole, 1, expires(), meta(files)), key),
		)
		if err != nil {
			t.Fatal(err)
		}

		return snapshot
	}

	snapshot := read(map[string]any{"targets.json": named(4), "delegated.json": named(2)})

	if file, has := snapshot.File(wire.TargetsRole); !has || file.Version != 4 {
		t.Errorf("targets: %+v, %t", file, has)
	}

	if file, has := snapshot.File("delegated"); !has || file.Version != 2 {
		t.Errorf("a role delegated to: %+v, %t", file, has)
	}

	if _, has := snapshot.File("another"); has {
		t.Error("a role the snapshot does not name is named")
	}

	for name, order := range map[string]struct {
		after map[string]any
		want  error
	}{
		"the same":       {map[string]any{"targets.json": named(4), "delegated.json": named(2)}, nil},
		"newer":          {map[string]any{"targets.json": named(5), "delegated.json": named(2)}, nil},
		"one more named": {map[string]any{"targets.json": named(4), "delegated.json": named(2), "more.json": named(1)}, nil},
		"older targets":  {map[string]any{"targets.json": named(3), "delegated.json": named(2)}, wire.ErrOrder},
		"an older role":  {map[string]any{"targets.json": named(4), "delegated.json": named(1)}, wire.ErrOrder},
		"a role dropped": {map[string]any{"targets.json": named(4)}, wire.ErrOrder},
	} {
		if err := read(order.after).After(snapshot); !errors.Is(err, order.want) {
			t.Errorf("%s: %v, want %v", name, err, order.want)
		}
	}

	for name, files := range map[string]map[string]any{
		"no targets":   {"delegated.json": named(1)},
		"targets at 0": {"targets.json": named(0)},
		"nothing":      {},
	} {
		document := tuftest.Sign(t, tuftest.Signed(wire.SnapshotRole, 1, expires(), meta(files)), key)
		if got, err := wire.ReadSnapshot(document); !errors.Is(err, wire.ErrMetadata) || got != nil {
			t.Errorf("%s: %v, want ErrMetadata", name, err)
		}
	}
}

func TestAFileIsTheOneNamed(t *testing.T) {
	t.Parallel()

	content := []byte("what is named")
	sum256, sum512 := sha256.Sum256(content), sha512.Sum512(content)
	hash256, hash512 := hex.EncodeToString(sum256[:]), hex.EncodeToString(sum512[:])
	length := int64(len(content))

	for name, file := range map[string]struct {
		hashes         map[string]string
		length         int64
		target, listed bool
	}{
		"by SHA-256":                         {map[string]string{"sha256": hash256}, length, true, true},
		"by SHA-512":                         {map[string]string{"sha512": hash512}, length, true, true},
		"by both":                            {map[string]string{"sha256": hash256, "sha512": hash512}, length, true, true},
		"in capitals":                        {map[string]string{"sha256": strings.ToUpper(hash256)}, length, true, true},
		"and by a hash that is not computed": {map[string]string{"sha256": hash256, "blake2b-256": "00"}, length, true, true},
		"by one that is not computed only":   {map[string]string{"blake2b-256": "00"}, length, false, true},
		"by no hash":                         {nil, length, false, true},
		"by no hash and no length":           {nil, 0, false, true},
		"by another's SHA-256":               {map[string]string{"sha256": hash512[:len(hash256)]}, length, false, false},
		"by another's SHA-512, its SHA-256":  {map[string]string{"sha256": hash256, "sha512": hash512[1:] + "0"}, length, false, false},
		"by a hash cut short":                {map[string]string{"sha256": hash256[:10]}, length, false, false},
		"by a hash that is no hexadecimal":   {map[string]string{"sha256": "zz" + hash256[2:]}, length, false, false},
		"by a hash of nothing":               {map[string]string{"sha256": ""}, length, false, false},
		"one byte longer":                    {map[string]string{"sha256": hash256}, length + 1, false, false},
		"one byte shorter":                   {map[string]string{"sha256": hash256}, length - 1, false, false},
	} {
		target := wire.Target{Length: file.length, Hashes: file.hashes}
		if err := target.Check(content); (err == nil) != file.target || err != nil && !errors.Is(err, wire.ErrContent) {
			t.Errorf("a file published, %s: %v, want held %t", name, err, file.target)
		}

		listed := wire.File{Version: 1, Length: file.length, Hashes: file.hashes}
		if err := listed.Check(content); (err == nil) != file.listed || err != nil && !errors.Is(err, wire.ErrContent) {
			t.Errorf("metadata, %s: %v, want held %t", name, err, file.listed)
		}
	}

	// A file published is of its length, where metadata is of any when none
	// is given.
	if err := (wire.Target{Hashes: map[string]string{"sha256": hash256}}).Check(
		content,
	); !errors.Is(
		err,
		wire.ErrContent,
	) {
		t.Errorf("a file published with no length: %v, want ErrContent", err)
	}

	if err := (wire.File{Hashes: map[string]string{"sha256": hash256}}).Check(content); err != nil {
		t.Errorf("metadata named with no length: %v", err)
	}

	for name, hashes := range map[string]struct {
		hashes map[string]string
		want   string
	}{
		"both":         {map[string]string{"sha256": strings.ToUpper(hash256), "sha512": hash512}, hash256},
		"SHA-512":      {map[string]string{"sha512": hash512}, hash512},
		"neither":      {map[string]string{"blake2b-256": "00"}, ""},
		"none that is": {map[string]string{"sha256": "zz", "sha512": hash512}, hash512},
		"nothing":      {nil, ""},
	} {
		if got := (wire.Target{Hashes: hashes.hashes}).Hash(); got != hashes.want {
			t.Errorf("the hash a file is served under, of %s: %q, want %q", name, got, hashes.want)
		}
	}
}
