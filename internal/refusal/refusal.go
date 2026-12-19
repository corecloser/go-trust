// Package refusal marks an error as a verification that does not hold.
package refusal

import "errors"

// Err is what every refusal is, to errors.Is. The root package exports it.
var Err = errors.New("refused")

// Of is reason as a refusal: its text and what it wraps are reason's.
func Of(reason error) error {
	return refused{reason: reason}
}

type refused struct{ reason error }

func (r refused) Error() string { return r.reason.Error() }

func (r refused) Unwrap() error { return r.reason }

// Is makes a refusal the marker itself, whatever its reason wraps.
func (refused) Is(target error) bool { return target == Err }
