// Package conformance is the tests of package sigstore that the sigstore
// project's own cases drive: the bundles of its conformance suite, each with
// whether a verifier is to believe it.
//
// It is a module of its own, built with the library as one workspace, which
// `just test` makes: what only judges the library stays out of its go.mod,
// and `go test ./...` at the root does not come here.
package conformance
