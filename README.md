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
| `cms` | the SHA-256 of an authority's root certificate, and the publisher's name under it | detached CMS (PKCS#7) in DER, by a code-signing certificate |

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
certificate writes it. The time the certificate is held to is the caller's to
give:

```go
publisher, err := cms.ParsePublisher(cms.Pin{
    Root: root, CommonName: "Releases", Organization: "Publisher Ltd",
})
// ...
publisher, err = publisher.Roots(served) // when the signature does not carry its root
// ...
err = publisher.Signed(content, signature, time.Now())
```

A certificate lasts a year or three, and what it signed is used for longer.
A pin that names a timestamp authority too, `TimestampRoot`, holds the
certificate to the time that authority says the signature was made, and
refuses a signature it did not date. The certificate that dates is one for
timestamping and nothing else, marked critical, as RFC 3161 has it.

A CMS signature carries its certificates, so the keys it is checked with are
its sender's to choose, and what it may hold is bounded for that: four
signers, two timestamps of each signature, a timestamp of one signer, and no
certificate, in the signature or in a file of roots, with an RSA key over
8192 bits. The content is hashed once for each digest the signers name.

A program's tests need a publisher that signs. `minisign/minisigntest`,
`openpgp/openpgptest` and `cms/cmstest` each make one: it gives out its pin
and its signatures, and never its key.

## Developing

Every workflow runs through `just`: `just lint`, `just test`, `just fix`;
`just --list` shows the rest. The contributor rules are in `AGENTS.md`.
