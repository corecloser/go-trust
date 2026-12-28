package tuf

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/jsontext"
	"fmt"
	"path"
	"slices"
	"strings"
)

// Targets is the metadata of a targets role: the files it publishes, and the
// roles it delegates others to.
type Targets struct {
	Signed

	// Files are the files the role publishes itself, by their names.
	Files map[string]Target

	keys     map[string]key
	roles    []wireDelegated
	succinct bool
}

type wireTargets struct {
	Targets     map[string]Target `json:"targets"`
	Delegations *wireDelegations  `json:"delegations"`
}

type wireDelegations struct {
	Keys     map[string]wireKey `json:"keys"`
	Roles    []wireDelegated    `json:"roles"`
	Succinct jsontext.Value     `json:"succinct_roles"` //nolint:tagliatelle // the name TUF gives the member
}

type wireDelegated struct {
	Role

	Name        string   `json:"name"`
	Terminating bool     `json:"terminating"`
	Paths       []string `json:"paths"`
	Prefixes    []string `json:"path_hash_prefixes"` //nolint:tagliatelle // the name TUF gives the member
}

// Delegate is a role another delegates a name to.
type Delegate struct {
	Name string
	// Terminating reports that no role after this one is asked for the name.
	Terminating bool
}

// ReadTargets reads the metadata of a targets role: the repository's own, or
// one it delegates to.
func ReadTargets(data []byte) (*Targets, error) {
	var body wireTargets

	signed, err := read(data, TargetsRole, &body)
	if err != nil {
		return nil, err
	}

	for name, file := range body.Targets {
		if file.Length < 0 {
			return nil, fmt.Errorf("%w: %q is named with the length %d", ErrMetadata, name, file.Length)
		}
	}

	targets := &Targets{Signed: signed, Files: body.Targets}

	if body.Delegations == nil {
		return targets, nil
	}

	targets.keys = readKeys(body.Delegations.Keys)
	targets.roles = body.Delegations.Roles
	targets.succinct = len(body.Delegations.Succinct) > 0 && body.Delegations.Succinct.Kind() != 'n'

	// A role is kept, and named by the snapshot, under its name: one that
	// took a name of the four, or another's, would be read in that one's
	// place.
	taken := map[string]struct{}{"": {}, RootRole: {}, TimestampRole: {}, SnapshotRole: {}, TargetsRole: {}}

	for _, role := range targets.roles {
		if _, is := taken[role.Name]; is {
			return nil, fmt.Errorf("%w: a delegation to a role named %q", ErrMetadata, role.Name)
		}

		taken[role.Name] = struct{}{}
	}

	return targets, nil
}

// Verify reports whether signed is signed as the role requires of one it
// delegates to.
func (t *Targets) Verify(role string, signed *Signed) error {
	for _, delegated := range t.roles {
		if delegated.Name == role {
			return verify(t.keys, role, delegated.Role, signed)
		}
	}

	return fmt.Errorf("%w: no delegation to a role %s", ErrMetadata, role)
}

// Delegates is the roles to ask for a name the role does not publish itself,
// in the order to ask them, up to the first that ends the search. It is
// [ErrUnsupported] for a role that delegates to succinct roles.
func (t *Targets) Delegates(name string) ([]Delegate, error) {
	if t.succinct {
		return nil, fmt.Errorf("%w: a delegation to succinct roles", ErrUnsupported)
	}

	var delegates []Delegate

	for _, role := range t.roles {
		if !role.takes(name) {
			continue
		}

		delegates = append(delegates, Delegate{Name: role.Name, Terminating: role.Terminating})

		if role.Terminating {
			break
		}
	}

	return delegates, nil
}

// takes reports whether a name is one the role is delegated: it matches one
// of the role's patterns, or its hash begins as one of the role's prefixes.
func (w wireDelegated) takes(name string) bool {
	if len(w.Paths) > 0 {
		return slices.ContainsFunc(w.Paths, func(pattern string) bool { return matches(pattern, name) })
	}

	digest := sha256.Sum256([]byte(name))
	hashed := hex.EncodeToString(digest[:])

	return slices.ContainsFunc(w.Prefixes, func(prefix string) bool { return strings.HasPrefix(hashed, prefix) })
}

// matches reports whether a name matches a pattern of a delegation: part for
// part between slashes, a wildcard standing for nothing that holds one.
func matches(pattern, name string) bool {
	patterns, parts := strings.Split(pattern, "/"), strings.Split(name, "/")
	if len(patterns) != len(parts) {
		return false
	}

	for index, part := range parts {
		// A pattern that is none matches nothing.
		if matched, err := path.Match(patterns[index], part); err != nil || !matched {
			return false
		}
	}

	return true
}
