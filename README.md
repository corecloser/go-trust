# go-trust

Who vouches for some content, and whether to believe them: the schemes a publisher signs
with, one package per scheme, each answering whether the publisher a program pins signed
what it fetched.

```go
import "go.farcloser.world/trust"
```

## Did the publisher I pin sign this?

A program pins a publisher where it is written, reads the pin once, and asks
of each thing it fetched whether that publisher signed it. The content is
handed over as a function that writes it, so a file of any size is read where
it is kept:

```go
publisher, err := minisign.ParsePublisher(pin)
if err != nil {
    return err // the pin is no key: nothing was fetched yet
}

err = publisher.Signed(func(into io.Writer) error {
    _, err := io.Copy(into, file)
    return err
}, signature)
```

`Signed` returns nil when the signature is the publisher's over that content.
Every verification that does not hold is `trust.ErrRefused` to
`errors.Is`, and its text says why; any other error is the content's own, and
no verdict. `trust.Bytes` is content already in memory.

Nothing here reads a clock, the environment or the system's trust store: what
a verification depends on is in its arguments.

| Package | The pin | The signature |
| --- | --- | --- |
| `minisign` | the public key as minisign prints it, Ed25519 or SLH-DSA | the `.minisig` or `.minisig2` file |
| `openpgp` | the whole fingerprint of the key that signs, RSA or Ed25519 | detached, armored or not, or within a clearsigned message |
| `cms` | the SHA-256 of an authority's certificate, its root or an intermediate, and the publisher's name under it | detached CMS (PKCS#7) in DER, by a code-signing certificate |

An OpenPGP publisher serves its key too, and the key block is read between
the pin and the signature, so that each call is about one served part:

```go
publisher, err := openpgp.ParsePublisher(fingerprint)
// ...
keys, err := publisher.Keys(block) // refused: no key block, or not the key pinned
// ...
err = keys.Signed(content, signature)
text, err := keys.Clearsigned(message) // text is what the signature covers
```

A block that does not hold the key pinned is refused where it is read, as
`openpgp.ErrNoKey`: the block's doing, where every other refusal is the
signature's, and before any content is fetched.

What is served may be anything, and costs its reader no more than the
publisher's own would. The key pinned is the one key a signature is checked
with: a block may hold any other beside it, of kinds this does not read too,
and none is used. A signature file holds 256 signatures at most, and the
content is hashed once for each digest they name, not once for each.

The pin is the whole of the trust: no key's expiry is read, and no
signature's. A signature whose signer marked critical something this does
not act on, its expiry say, is refused rather than taken without it.

A certificate authority's root vouches for every customer it sold a
certificate to, so a CMS pin is the root and the publisher's name as its
certificate writes it. The certificate pinned is the only one trusted, and
may be an intermediate of the authority, which vouches for fewer: the chain
stops at it, so its root need not be carried or served. The time the
certificate is held to is the caller's to give:

```go
publisher, err := cms.ParsePublisher(cms.Pin{
    Root: root, CommonName: "Releases", Organization: "Publisher Ltd",
})
// ...
publisher, err = publisher.Roots(served) // when the signature does not carry the certificate pinned
// ...
err = publisher.Signed(content, signature, time.Now())
```

A certificate lasts a year or three, and what it signed is used for longer.
A pin that names a timestamp authority too, `TimestampRoot`, holds the
certificate to the time that authority says the signature was made, and
refuses a signature it did not date. The certificate that dates is one for
timestamping and nothing else, marked critical, as RFC 3161 has it, and one
that issues no certificate.

A CMS signature carries its certificates, so the keys it is checked with are
its sender's to choose, and what it may hold is bounded for that: four
signers, two timestamps of each signature, a timestamp of one signer, and no
certificate, in the signature or in a file of roots, with an RSA key over
8192 bits. The content is hashed once for each digest the signers name.

A program's tests need a publisher that signs. `minisign/minisigntest`,
`openpgp/openpgptest` and `cms/cmstest` each make one: it gives out its pin
and its signatures, and never its key.

## What does the repository I pin publish?

Some publishers do not sign each file for a key a program pins: they run a
[TUF](https://theupdateframework.io) repository, whose root says which keys sign what it
publishes, and which changes them as they age. `tuf` reads a file from one. The pin is the
root the program was built with, and the address of the repository:

```go
repository, err := tuf.ParseRepository(root, "https://tuf.example.org")
if err != nil {
    return err // the pin is no root, or no https URL: nothing was fetched yet
}

content, err := repository.Target(ctx, "trusted_root.json", tuf.Source{
    Dir:    kept,   // what the repository published, kept between two calls
    Client: client, // reads the repository
}, time.Now())
```

`Target` returns the file the repository's current metadata names, whole. Every call starts
from the pin and follows each root published since, so nothing is believed for being on
disk. What the repository does wrong is `trust.ErrRefused`: metadata not signed as the roots
require, expired at the time given, or older than what `Dir` keeps, a file that is not the
one named, a name it does not publish. Any other error is no verdict: the repository could
not be read, which is `tuf.ErrUnread` (a request that failed, an answer that is neither the
file nor its absence, a body cut short, a file it does not have, the root after its last
aside),
or `Dir` could not be used, which is not.

A name the repository's own targets do not publish is looked for under the roles they
delegate it to, by its path or by its hash, each role asked before those it delegates to.
The keys that sign are Ed25519, ECDSA over P-256 or P-384, RSA-PSS with SHA-256, and
ML-DSA-44, 65 or 87 as
[TAP 21](https://github.com/theupdateframework/taps/blob/master/tap21.md) has them sign: a
key of another kind signs nothing. A timestamp is read up to 16,384 bytes, and an ML-DSA
signature is 2,420 to 4,627 bytes, written as twice as many characters: a timestamp role
that requires two ML-DSA-87 keys, three ML-DSA-65 or four ML-DSA-44 is longer than that,
and refused. Succinct roles are not read: a name looked for under them is
`errors.ErrUnsupported`, and no verdict.

`Dir` keeps what the repository published, the roots among it, and that is what holds the
repository to its word: once a root was read, the repository as it was before that root is
refused. A `Dir` is one repository's; calls that share one, in a process or in several, go
one at a time, and one that waits for its turn waits no longer than its context.

With no `Client` nothing is fetched, and what `Dir` keeps answers for as long as it has not
expired, verified from the pin as it is with one. The repository then does nothing, so
nothing is refused but a name the metadata kept does not publish: a `Dir` that does not hold
the file, that has expired, or that is not what was kept, is `tuf.ErrOffline`.

The client is the caller's, and so are its proxy, its trust store and its timeouts. The
time is the caller's too, and no time is refused.

`tuf/tuftest` is a repository for a program's tests: it publishes files, changes its keys,
and is served by any `http.Server`.

## Did the publisher I pin sign this, under the sigstore I pin?

A [sigstore](https://www.sigstore.dev) issues a certificate, good for minutes, to whoever
proves an identity to it, and its logs and timestamp authorities vouch for when that
certificate signed. `sigstore` verifies a signature made that way, a sigstore bundle. There
are two pins. One is the sigstore: its trusted root, the `trusted_root.json` it publishes
through TUF, and the proof a signature must come with. The other is the publisher: a
function that judges what the certificate says of who signed, since anyone gets a
certificate for their own identity.

```go
authority, err := sigstore.ParseAuthority(trustedRoot, sigstore.Proof{
    CertificateLogs: 1, // logs that signed they hold the certificate
    Logs:            1, // transparency logs that hold the signature
    Times:           1, // times the signature is dated at
})
// ...
statement, err := authority.Signed(digest.SHA256.Of(content), bundle, func(signer sigstore.Signer) error {
    if signer.Issuer != issuer || signer.Subject != subject {
        return errNotThePublisher
    }

    return nil
})
```

`Signed` returns nil when the bundle holds and the function accepted its signer, and
`trust.ErrRefused` otherwise, the function's own error within it. The function is told what
the certificate says: the issuer, the subject, and what an issuer states of a build (the
workflow, the repository and its ref, the runner), under Fulcio's names. A publisher is
often not one exact subject, a workflow at any ref or a tag that matches, which is why the
judgement is a function and not a value.

A signature is dated by a timestamp authority, or by a log's own date for its entry; the
second counts toward `Times` only when `Logs` asks for logs.

When the bundle signs a statement about the content, an attestation, `Signed` returns its
type and its predicate, the JSON that was signed, byte for byte. The content is named by
its digest, a [go-integrity](https://github.com/corecloser/go-integrity) `digest.Digest`,
of the algorithm the signature was made over.

Verification reads its arguments and nothing else: no network, and no clock, the
certificate being held to the times the proof dates the signature at.

What is read of a sigstore, anything else being refused:

- a bundle of version 0.1, 0.2 or 0.3 signed with a certificate, as the JSON the sigstore
  projects write; one signed with a key names nobody;
- a signature by a key on P-256, P-384 or P-521, an RSA key of 2048, 3072 or 4096 bits, or
  an Ed25519 key, over the content's digest or over an in-toto statement in a DSSE envelope;
- a certificate for one name, a URI or an email address, whose path to an authority is
  built from the trusted root's certificates alone;
- log entries of the first Rekor (`hashedrekord`, `dsse`, `intoto`) and of the second
  (`hashedrekord`), under a log's key on P-256, P-384 or P-521, an Ed25519 key, or an RSA
  key of 2048, 3072 or 4096 bits; under a log's ML-DSA-44 key, a promise of the first Rekor
  and no proof;
- RFC 3161 timestamps signed by a certificate kept for that, which issues no other.

## Developing

Every workflow runs through `just`: `just lint`, `just test`, `just fix`;
`just --list` shows the rest. The contributor rules are in `AGENTS.md`.
