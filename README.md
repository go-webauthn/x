<!--
SPDX-FileCopyrightText: 2026 The go-webauthn Authors

SPDX-License-Identifier: BSD-3-Clause
-->

# Low-Level Packages for WebAuthn (go-webauthn/x)

<p align="center">
  <a href="https://pkg.go.dev/github.com/go-webauthn/x"><picture><source media="(prefers-color-scheme: dark)" srcset="https://shieldcn.dev/badge/go-reference-blue.svg?logo=go&logoColor=%2300add8&mode=dark&size=sm&variant=outline"><img alt="Go Reference" src="https://shieldcn.dev/badge/go-reference-blue.svg?logo=go&logoColor=%2300add8&mode=light&size=sm&variant=outline"></picture></a>
  <a href="https://github.com/go-webauthn/x/actions/workflows/go.yml"><picture><source media="(prefers-color-scheme: dark)" srcset="https://shieldcn.dev/badge/dynamic/json.svg?url=https%3A%2F%2Fimg.shields.io%2Fgithub%2Factions%2Fworkflow%2Fstatus%2Fgo-webauthn%2Fx%2Fgo.yml.json%3Fbranch%3Dmaster&query=%24.message&label=build&logo=githubactions&logoColor=%232088ff&mode=dark&size=sm&variant=outline"><img alt="Build" src="https://shieldcn.dev/badge/dynamic/json.svg?url=https%3A%2F%2Fimg.shields.io%2Fgithub%2Factions%2Fworkflow%2Fstatus%2Fgo-webauthn%2Fx%2Fgo.yml.json%3Fbranch%3Dmaster&query=%24.message&label=build&logo=githubactions&logoColor=%232088ff&mode=light&size=sm&variant=outline"></picture></a>
  <a href="https://github.com/go-webauthn/x/tags"><picture><source media="(prefers-color-scheme: dark)" srcset="https://shieldcn.dev/badge/dynamic/json.svg?url=https%3A%2F%2Fimg.shields.io%2Fgithub%2Fv%2Ftag%2Fgo-webauthn%2Fx.json%3Fsort%3Dsemver&query=%24.message&label=tag&logo=github&logoColor=%23181717&mode=dark&size=sm&variant=outline"><img alt="GitHub Tag" src="https://shieldcn.dev/badge/dynamic/json.svg?url=https%3A%2F%2Fimg.shields.io%2Fgithub%2Fv%2Ftag%2Fgo-webauthn%2Fx.json%3Fsort%3Dsemver&query=%24.message&label=tag&logo=github&logoColor=%23181717&mode=light&size=sm&variant=outline"></picture></a>
  <a href="https://github.com/go-webauthn/x/blob/master/go.mod"><picture><source media="(prefers-color-scheme: dark)" srcset="https://shieldcn.dev/badge/dynamic/json.svg?url=https%3A%2F%2Fimg.shields.io%2Fgithub%2Fgo-mod%2Fgo-version%2Fgo-webauthn%2Fx.json&query=%24.message&label=go&logo=go&logoColor=%2300add8&mode=dark&size=sm&variant=outline"><img alt="Go Version" src="https://shieldcn.dev/badge/dynamic/json.svg?url=https%3A%2F%2Fimg.shields.io%2Fgithub%2Fgo-mod%2Fgo-version%2Fgo-webauthn%2Fx.json&query=%24.message&label=go&logo=go&logoColor=%2300add8&mode=light&size=sm&variant=outline"></picture></a>
  <a href="https://codecov.io/gh/go-webauthn/x"><picture><source media="(prefers-color-scheme: dark)" srcset="https://shieldcn.dev/badge/dynamic/json.svg?url=https%3A%2F%2Fimg.shields.io%2Fcodecov%2Fc%2Fgithub%2Fgo-webauthn%2Fx.json&query=%24.message&label=coverage&logo=codecov&logoColor=%23f01f7a&mode=dark&size=sm&variant=outline"><img alt="Codecov" src="https://shieldcn.dev/badge/dynamic/json.svg?url=https%3A%2F%2Fimg.shields.io%2Fcodecov%2Fc%2Fgithub%2Fgo-webauthn%2Fx.json&query=%24.message&label=coverage&logo=codecov&logoColor=%23f01f7a&mode=light&size=sm&variant=outline"></picture></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/go-webauthn/x"><picture><source media="(prefers-color-scheme: dark)" srcset="https://shieldcn.dev/badge/dynamic/json.svg?url=https%3A%2F%2Fimg.shields.io%2Fossf-scorecard%2Fgithub.com%2Fgo-webauthn%2Fx.json&query=%24.message&label=openssf%20scorecard&logo=data%3Aimage%2Fsvg%2Bxml%3Bbase64%2CPHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAyMzAgMjMwIiBmaWxsLXJ1bGU9ImV2ZW5vZGQiPjxwYXRoIGQ9Ik0xMTgsMiAxMzIsMiAxNDUsNyAxNTYsMTcgMTYzLDM0IDE2MSw1MiAxNDUsNzcgMTM0LDEwNCAxMjksMTIzIDEzNCwxMjUgMTQ2LDEzOSAxNTksMTQxIDE2MywxMzYgMTY2LDEzNiAxODEsMTQ4IDE5NCwxNTMgMjEyLDE1MyAyMTYsMTUxIDIyMSwxNTMgMjI3LDE4NyAyMjUsMjI5IDI3LDIyOSAyNywyMjQgMzUsMjE2IDI0LDE5NCAyNCwxODUgMjcsMTc5IDU0LDE1MCA3MCwxMzkgODMsMTM0IDg2LDEyNSA5OCwxMTggMTAyLDEwNyAxMjAsNzggMTEyLDc1IDg2LDgyIDYxLDgyIDU2LDc4IDU2LDc1IDYzLDY2IDg4LDQ0IDg4LDMxIDk1LDE2IDEwNSw3IDExOCwyWiIvPjwvc3ZnPg%3D%3D&logoColor=%230f3b63&mode=dark&size=sm&variant=outline"><img alt="OpenSSF Scorecard" src="https://shieldcn.dev/badge/dynamic/json.svg?url=https%3A%2F%2Fimg.shields.io%2Fossf-scorecard%2Fgithub.com%2Fgo-webauthn%2Fx.json&query=%24.message&label=openssf%20scorecard&logo=data%3Aimage%2Fsvg%2Bxml%3Bbase64%2CPHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAyMzAgMjMwIiBmaWxsLXJ1bGU9ImV2ZW5vZGQiPjxwYXRoIGQ9Ik0xMTgsMiAxMzIsMiAxNDUsNyAxNTYsMTcgMTYzLDM0IDE2MSw1MiAxNDUsNzcgMTM0LDEwNCAxMjksMTIzIDEzNCwxMjUgMTQ2LDEzOSAxNTksMTQxIDE2MywxMzYgMTY2LDEzNiAxODEsMTQ4IDE5NCwxNTMgMjEyLDE1MyAyMTYsMTUxIDIyMSwxNTMgMjI3LDE4NyAyMjUsMjI5IDI3LDIyOSAyNywyMjQgMzUsMjE2IDI0LDE5NCAyNCwxODUgMjcsMTc5IDU0LDE1MCA3MCwxMzkgODMsMTM0IDg2LDEyNSA5OCwxMTggMTAyLDEwNyAxMjAsNzggMTEyLDc1IDg2LDgyIDYxLDgyIDU2LDc4IDU2LDc1IDYzLDY2IDg4LDQ0IDg4LDMxIDk1LDE2IDEwNSw3IDExOCwyWiIvPjwvc3ZnPg%3D%3D&logoColor=%230f3b63&mode=light&size=sm&variant=outline"></picture></a>
  <a href="https://github.com/go-webauthn/x/blob/master/LICENSE"><picture><source media="(prefers-color-scheme: dark)" srcset="https://shieldcn.dev/github/go-webauthn/x/license.svg?logo=opensourceinitiative&logoColor=%233da639&mode=dark&size=sm&variant=outline"><img alt="License" src="https://shieldcn.dev/github/go-webauthn/x/license.svg?logo=opensourceinitiative&logoColor=%233da639&mode=light&size=sm&variant=outline"></picture></a>
</p>

<p align="center">
  <img src=".github/assets/gopher.svg" alt="A Go gopher in front of a shield, with a loupe over one eye and a screwdriver in its hand. It holds a hardware security key with an open case, which shows the chip with a passkey on it" width="280">
</p>

The low-level packages of [go-webauthn/webauthn](https://github.com/go-webauthn/webauthn), a Go library for
[Web Authentication](https://www.w3.org/TR/webauthn-3/) and passkeys. They encode and decode ASN.1, check whether an
X.509 certificate is revoked, and have the secp256k1 curve, which the COSE algorithm `ES256K` uses. For passkeys in an
application, use that library instead.

Every package is a fork of an upstream source, with changes of ours. [FORKS.md](FORKS.md) has where each is from. The
module depends on `golang.org/x/crypto`, and on testify in its tests.

## Installation

```shell
go get github.com/go-webauthn/x
```

Until version 1.0.0, a new minor version can break your code.

## Usage

### Revocation

```go
verifier := &revoke.Verifier{HardFail: true}

revoked, ok, err := verifier.VerifyCertificate(ctx, cert, issuer)
```

`issuer` is the certificate which issued `cert`, from a chain which you have already verified. When `ok` is false the
status isn't known, and `err` says why.

### ASN.1

The API is that of `encoding/asn1` in the standard library, with options:

```go
rest, err := asn1.Unmarshal(data, &value, asn1.WithUnmarshalAllowBERIntegers(true))
```

Some authenticators encode the integers of an ECDSA signature in a way that DER does not allow. This makes DER of it:

```go
der, err := asn1.NormalizeECDSASignature(sig)
```

### secp256k1

```go
key, err := secp256k1.ParsePubKey(publicKey)

signature, err := ecdsa.ParseDERSignature(der)

valid := signature.Verify(hash, key)
```

## Documentation

The official documentation of this library is its
[Go package documentation](https://pkg.go.dev/github.com/go-webauthn/x). This README is only an overview.

| Subject                                                                    | Package                                                                                        |
| -------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------- |
| Encoding and decoding ASN.1, with options which the standard library lacks | [`encoding/asn1`](https://pkg.go.dev/github.com/go-webauthn/x/encoding/asn1)                   |
| The revocation status of X.509 certificates, by CRL and OCSP               | [`revoke`](https://pkg.go.dev/github.com/go-webauthn/x/revoke)                                 |
| Keys and operations of the secp256k1 curve                                 | [`crypto/secp256k1`](https://pkg.go.dev/github.com/go-webauthn/x/crypto/secp256k1)             |
| ECDSA signatures with the secp256k1 curve                                  | [`crypto/secp256k1/ecdsa`](https://pkg.go.dev/github.com/go-webauthn/x/crypto/secp256k1/ecdsa) |
| The BLAKE-256 and BLAKE-224 hashes                                         | [`crypto/blake256`](https://pkg.go.dev/github.com/go-webauthn/x/crypto/blake256)               |

[FORKS.md](FORKS.md) has the upstream source and commit of each package, our changes to it, and how to find newer
upstream changes.

## Security

- `revoke` treats a certificate whose status can't be determined as not revoked, unless `HardFail` is set. Check `ok`.
- `revoke` requests the URLs which a certificate names. Verify its chain first.
- `asn1.NormalizeECDSASignature` lets different bytes verify as the same signature. Do not use it where the encoding of
  a signature matters, such as when it identifies something.

## Go Version Support Policy

This library officially supports only the versions of go listed below. Other versions of go are not supported and are
not tested. This rule applies at the time of a published release.

- go 1.27
- go 1.26

This library is intended to be used with [Go Toolchains](https://go.dev/doc/toolchain) as indicated by the `toolchain`
directive in the `go.mod`. Go's own [compatibility promise](https://go.dev/doc/go1compat) usually makes upgrading the
toolchain painless.

This library handles a critical element of security in dependent projects, so we prefer security over backwards
compatibility wherever the two conflict.

## Feature Support

Legend: ✅ supported, 🟡 partially supported, ❌ not supported.

| Specification                                                                                     | Status | Notes                                                                                   |
| ------------------------------------------------------------------------------------------------- | :----: | --------------------------------------------------------------------------------------- |
| [X.690: Distinguished Encoding Rules (DER)](https://www.itu.int/rec/T-REC-X.690)                  |   🟡   | BER is not supported, apart from an option for integers which are not minimally encoded |
| [RFC 5280: Certificate Revocation Lists](https://datatracker.ietf.org/doc/html/rfc5280#section-5) |   🟡   | No delta or indirect CRLs. Only distribution points with HTTP or HTTPS                  |
| [RFC 6960: Online Certificate Status Protocol](https://datatracker.ietf.org/doc/html/rfc6960)     |   🟡   | No nonces. Only responders with HTTP or HTTPS                                           |
| [SEC 2: secp256k1](https://www.secg.org/sec2-v2.pdf)                                              |   ✅   | Only this curve                                                                         |
| [RFC 6979: Deterministic ECDSA](https://datatracker.ietf.org/doc/html/rfc6979)                    |   ✅   | For signatures with secp256k1                                                           |

## Development

- `scripts/lint.sh` runs the linters.
- `go test ./...` runs the tests. With `-tags purego`, they run without the assembly for amd64.
- Keep forked files easy to compare with upstream, and record each change to them in [FORKS.md](FORKS.md).

## License

[BSD-3-Clause](LICENSE)

The forks keep the license of their upstream source:

- [crypto/blake256](crypto/blake256/LICENSE) and [crypto/secp256k1](crypto/secp256k1/LICENSE) are under the ISC License.
- [encoding/asn1](encoding/asn1/LICENSE) is under the BSD-3-Clause license of the Go Authors.
- [revoke](revoke/LICENSE) is under the BSD-2-Clause license of CloudFlare.

## Thanks

The mascot is based on the Go gopher, designed by [Renée French](https://reneefrench.blogspot.com/) and licensed under
[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
