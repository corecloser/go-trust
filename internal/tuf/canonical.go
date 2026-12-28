package tuf

import (
	"bytes"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
)

// maxDepth is how many arrays and objects, one in another, a value is read
// to: an object is copied once into each object that holds it.
const maxDepth = 32

var (
	errNumber   = errors.New("a number that is no integer written plainly")
	errTrailing = errors.New("something follows the value")
	errDeep     = errors.New("arrays and objects one in another past what is read")
)

// Canonical is a JSON value in the form a TUF signature is over (OLPC's
// canonical JSON): the members of an object sorted by the bytes of their
// names, nothing between two tokens, a string as its bytes with only the
// backslash and the double quote escaped, and no number but an integer.
//
// It refuses what has no such form: a number with a fraction, an exponent, a
// zero before it or a sign before zero. A name written twice in an object,
// and text that is not UTF-8, are no JSON it reads, nor is a value of more
// than 32 arrays and objects one in another. The form is itself no
// JSON when a string of it holds a control character, which it writes as it
// is.
func Canonical(value []byte) ([]byte, error) {
	decoder := jsontext.NewDecoder(bytes.NewReader(value))

	canonical, err := appendCanonical(decoder, make([]byte, 0, len(value)))
	if err != nil {
		return nil, err
	}

	if _, err = decoder.ReadToken(); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%w: %w", ErrMetadata, errTrailing)
	}

	return canonical, nil
}

// member is a member of an object, its value already canonical.
type member struct {
	name  string
	value []byte
}

func appendCanonical(decoder *jsontext.Decoder, into []byte) ([]byte, error) {
	token, err := decoder.ReadToken()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMetadata, err)
	}

	if decoder.StackDepth() > maxDepth {
		return nil, fmt.Errorf("%w: %w", ErrMetadata, errDeep)
	}

	switch token.Kind() {
	case jsontext.KindString:
		return appendString(into, token.String()), nil
	case jsontext.KindNumber:
		number := token.String()
		if !plainInteger(number) {
			return nil, fmt.Errorf("%w: %w: %s", ErrMetadata, errNumber, number)
		}

		return append(into, number...), nil
	case jsontext.KindBeginArray:
		return appendArray(decoder, into)
	case jsontext.KindBeginObject:
		return appendObject(decoder, into)
	case jsontext.KindNull, jsontext.KindTrue, jsontext.KindFalse:
		// A token gives each as it is written.
		return append(into, token.String()...), nil
	case jsontext.KindInvalid, jsontext.KindEndObject, jsontext.KindEndArray:
	}

	// The decoder gives none of these where a value is to be.
	return nil, fmt.Errorf("%w: %s where a value is to be", ErrMetadata, token.Kind())
}

func appendArray(decoder *jsontext.Decoder, into []byte) ([]byte, error) {
	var err error

	into = append(into, '[')

	for first := true; decoder.PeekKind() != ']'; first = false {
		if !first {
			into = append(into, ',')
		}

		if into, err = appendCanonical(decoder, into); err != nil {
			return nil, err
		}
	}

	if _, err = decoder.ReadToken(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMetadata, err)
	}

	return append(into, ']'), nil
}

func appendObject(decoder *jsontext.Decoder, into []byte) ([]byte, error) {
	var members []member

	for decoder.PeekKind() != '}' {
		name, err := decoder.ReadToken()
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrMetadata, err)
		}

		// The token is the decoder's until its next read.
		named := member{name: name.String()}

		if named.value, err = appendCanonical(decoder, nil); err != nil {
			return nil, err
		}

		members = append(members, named)
	}

	if _, err := decoder.ReadToken(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMetadata, err)
	}

	slices.SortFunc(members, func(one, other member) int { return strings.Compare(one.name, other.name) })

	into = append(into, '{')

	for index, named := range members {
		if index > 0 {
			into = append(into, ',')
		}

		into = append(appendString(into, named.name), ':')
		into = append(into, named.value...)
	}

	return append(into, '}'), nil
}

func appendString(into []byte, text string) []byte {
	into = append(into, '"')

	for index := range len(text) {
		if text[index] == '"' || text[index] == '\\' {
			into = append(into, '\\')
		}

		into = append(into, text[index])
	}

	return append(into, '"')
}

// plainInteger reports whether a JSON number is an integer written as its
// digits: what every writer of the canonical form writes the same.
func plainInteger(number string) bool {
	digits := strings.TrimPrefix(number, "-")

	if digits == "" || digits[0] == '0' && number != "0" {
		return false
	}

	return strings.Trim(digits, "0123456789") == ""
}
