package trust

import (
	"io"

	"go.farcloser.world/trust/internal/refusal"
)

// Content writes the content a signature is over into a writer, whole, and
// returns the error that kept it from doing so. Content of any size is so
// read where it is kept, and never held here. A verification may call it
// more than once, and it must write the same bytes each time.
type Content func(into io.Writer) error

// Bytes is content held in memory.
func Bytes(content []byte) Content {
	return func(into io.Writer) error {
		_, err := into.Write(content)

		return err //nolint:wrapcheck // the writer's own error, for the verification to return as it is
	}
}

// ErrRefused is every verification that does not hold: errors.Is reports it
// for a signature that is not the publisher's, whatever the reason, and the
// error's text is the reason. An error that is not ErrRefused is no verdict:
// the content could not be read.
var ErrRefused = refusal.Err
