// Package conformance is the tests that hold the library to what others
// wrote. Package sigstore is driven by the sigstore project's own cases: the
// bundles of its conformance suite, each with whether a verifier is to
// believe it. Package tuf is read beside go-tuf: each reads the repositories
// the other writes, and both are to read the same of every one.
//
// It is a module of its own, built with the library as one workspace, which
// `just test` makes: what only judges the library stays out of its go.mod,
// and `go test ./...` at the root does not come here.
package conformance
