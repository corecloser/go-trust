package tuf

import "fmt"

// Root is the metadata of the root role: the keys of the four roles every
// repository has, and how many of them each requires.
type Root struct {
	Signed

	// Consistent reports whether the repository serves a file under a name
	// that says which it is: metadata by its version, a target by its hash.
	Consistent bool

	keys  map[string]key
	roles map[string]Role
}

type wireRoot struct {
	Consistent bool               `json:"consistent_snapshot"` //nolint:tagliatelle // the name TUF gives the member
	Keys       map[string]wireKey `json:"keys"`
	Roles      map[string]Role    `json:"roles"`
}

// ReadRoot reads the metadata of the root role, which it requires to be
// signed as it says a root is.
func ReadRoot(data []byte) (*Root, error) {
	root, err := unsignedRoot(data)
	if err != nil {
		return nil, err
	}

	if err = root.Verify(RootRole, &root.Signed); err != nil {
		return nil, err
	}

	return root, nil
}

// unsignedRoot reads a root that nothing is yet known to have signed.
func unsignedRoot(data []byte) (*Root, error) {
	var body wireRoot

	signed, err := read(data, RootRole, &body)
	if err != nil {
		return nil, err
	}

	root := &Root{Signed: signed, Consistent: body.Consistent, keys: readKeys(body.Keys), roles: body.Roles}

	for _, role := range [...]string{RootRole, TimestampRole, SnapshotRole, TargetsRole} {
		if _, has := root.roles[role]; !has {
			return nil, fmt.Errorf("%w: a root with no role %s", ErrMetadata, role)
		}
	}

	return root, nil
}

// Next reads the root that follows this one: the version after it, signed
// as this one says a root is, and as it says so itself.
func (r *Root) Next(data []byte) (*Root, error) {
	next, err := unsignedRoot(data)
	if err != nil {
		return nil, err
	}

	if next.Version != r.Version+1 {
		return nil, fmt.Errorf("%w: the root %d after the root %d", ErrOrder, next.Version, r.Version)
	}

	// This root first: until it has signed the next, the keys that one
	// lists are whatever its writer chose them to be.
	if err = r.Verify(RootRole, &next.Signed); err != nil {
		return nil, err
	}

	if err = next.Verify(RootRole, &next.Signed); err != nil {
		return nil, err
	}

	return next, nil
}

// Verify reports whether signed is signed as the root requires of one of its
// four roles.
func (r *Root) Verify(role string, signed *Signed) error {
	required, has := r.roles[role]
	if !has {
		return fmt.Errorf("%w: a root with no role %s", ErrMetadata, role)
	}

	return verify(r.keys, role, required, signed)
}
