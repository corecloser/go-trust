# Conformance cases

`bundle-verify/` and `a.txt` are the offline verification cases of the
sigstore project's conformance suite, copied as they are from
<https://github.com/sigstore/sigstore-conformance>, `test/assets/`, at commit
[`c1624868f2fc`](https://github.com/sigstore/sigstore-conformance/tree/c1624868f2fc/test/assets/bundle-verify),
which its README states to be under the Apache License, version 2.0, whose
text is `LICENSE-sigstore-conformance`. Each directory is a case, named for
what it shows and ending in `_fail` when the bundle is to be refused; its
`README` says why.

A case that brings no `trusted_root.json` of its own is held to the trusted
root of the public sigstore, `sigstore/testdata/trusted_root.json`.
