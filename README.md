# hsulab-connect-protocol

Go packages for the HsuLab Connect wire protocol, shared by the `hsulab` command line client and
its `hsulabd` machine daemon (public) and by the HsuLab Connect service (a separate, private
repository). The module contains only what both sides must agree on byte for byte. It has no
server, no database and no network listener.

## What is here

| Path | Contents |
|---|---|
| `pkg/jcs` | RFC 8785 JSON Canonicalization (integer subset), used before signing |
| `pkg/policy` | Signed document envelopes, Ed25519 and WebAuthn verification, and the policy, device-chain, enrollment, account-removal, session-key and terminal-key rules; the requester proof (v1 array, v2 with a terminal key) |
| `pkg/noise` | Noise IK handshake and transport encryption over one protocol stream; the static key may be held outside the process (WebCrypto) |
| `pkg/clientstream` | Client side of a data stream over any `io.ReadWriteCloser`: StreamHeader and proof framing, the Noise prologue, the relay's browser challenge and hello, and the open sequences for a device and a browser terminal |
| `pkg/transport` | Client side of the `hsulab-connect/1` transports: QUIC, TLS over TCP with yamux, and WebSocket with yamux; the dial race, path upgrades, path memory and reconnect backoff |
| `pkg/wordlist` | Six-word fingerprint rendering (EFF Short Wordlist #1, see `pkg/wordlist/NOTICE`) |
| `proto/hsulab/connect/v1` | `control.proto`, the control and data stream messages; generated Go in `proto/gen` |
| `testdata/vectors` | Deterministic, test-only vectors for the signed-document rules; the TypeScript dashboard checks the same expectations |
| `tools/genvectors` | Generator for `testdata/vectors` |

The wire protocol (stream framing, the Hello and Welcome exchange, the document formats and the
limits) is specified in the server repository. This module implements it on the client side and
exposes the same signature and key-ID rules to the server.

Keys in `testdata/vectors` are derived from public labels. They are test material and authorize
nothing.

## Stability

Version `v0.x` is a pre-release. Wire messages only gain fields. A change that removes or renumbers
a field, or changes a canonical form or a signature rule, needs a new protocol version and ALPN.

## Development

Tooling is pinned with [mise](https://mise.jdx.dev) (`mise.toml`).

```sh
mise run check            # golangci-lint, go vet, go test -race, and generated-code check
mise run generate         # regenerate proto/gen with buf (proto/ changes)
mise run vectors          # regenerate testdata/vectors (ECDSA bytes change; run the tests after)
```

Protobuf code is generated with `buf` and the `protoc-gen-go` tool declared in `go.mod`. The
generated files are checked in and `mise run check` fails when they are stale.

## License

MIT. See `LICENSE`. The EFF Short Wordlist #1 used by `pkg/wordlist` is licensed separately under
CC BY 3.0 US; see `pkg/wordlist/NOTICE`.
