# hsulab-connect-protocol

Go packages for the HsuLab Connect wire protocol, shared by the `hsulab` command line client and
its `hsulabd` machine daemon (public) and by the HsuLab Connect service (a separate, private
repository). The module contains only what both sides must agree on byte for byte. It has no
server, no database and no network listener.

## What is here

| Path | Contents |
|---|---|
| `pkg/jcs` | RFC 8785 JSON Canonicalization (integer subset), used before signing |
| `pkg/policy` | Signed document envelopes, Ed25519 and WebAuthn verification, and the policy, device-chain, enrollment, account-removal, session-key, terminal-key and key-revocation rules; the requester proof (one JSON object: links, plus the terminal key and its delegation from a browser). Machine reports are not signed documents |
| `pkg/noise` | Noise IK handshake and transport encryption over one protocol stream; the static key may be held outside the process (WebCrypto) |
| `pkg/clientstream` | Client side of a data stream over any `io.ReadWriteCloser`: StreamHeader and requester proof framing, the Noise prologue, the relay's browser challenge and hello, and the open sequences for a device and a browser terminal |
| `pkg/transport` | Client side of the `hsulab-connect/1` transports: QUIC, TLS over TCP with yamux, and WebSocket with yamux; the dial race, path upgrades, path memory and reconnect backoff |
| `cmd/webterm` | The browser web terminal (Go to WebAssembly): relay hello, Noise and SSH end to end, keys in WebCrypto through callbacks; see below |
| `pkg/wordlist` | Six-word fingerprint rendering (EFF Short Wordlist #1, see `pkg/wordlist/NOTICE`) |
| `proto/hsulab/connect/v1` | `control.proto`, the control and data stream messages; generated Go in `proto/gen`. Machine report frames are plain control messages (no signature): `Hello` (kind `daemon_hello`), `Inventory` (`inventory`), `Metrics` (`metrics`), `RouteState` (`route_state`), `CommandResult` (`command_result`), `PolicyResult` (`policy_result`), `LocalAccounts` (`local_accounts`), `AccountRemovalResult` (`account_removal_result`), `AccountCreateResult` (`account_create_result`), `SshdStatus` (`sshd_status`). `HostKeys` and `GrantNoticeOut` keep their own signatures |
| `testdata/vectors` | Deterministic, test-only vectors for the signed-document rules; the TypeScript dashboard checks the same expectations |
| `tools/genvectors` | Generator for `testdata/vectors` |

The wire protocol (stream framing, the Hello and Welcome exchange, the document formats and the
limits) is specified in the server repository. This module implements it on the client side and
exposes the same signature and key-ID rules to the server.

Keys in `testdata/vectors` are derived from public labels. They are test material and authorize
nothing.

## Web terminal (`cmd/webterm`)

`mise run webterm` builds `dist/webterm/webterm.wasm` and copies Go's `wasm_exec.js` next to it. Loading
the module sets `globalThis.hsulabWebterm = {version, open(config)}`. `open` returns a handle
`{write(Uint8Array | string), resize(cols, rows), close()}` at once and connects in the background. Call the
handle's methods on the handle; after the session ends they become no-ops.

`config` carries `relayURL` (`wss://`, or `ws://` to localhost only), `userId`, `machineId`, `grantId`,
`terminalKeyId`, `proof` (the requester proof JSON, with `terminal`), `targetNoiseKey`, `machinePublicKey`, `genesisKeyId`,
`genesis` (the machine's enrollment approval bundle JSON: the signed `hsulab.enrollment-approval/1` envelope that
carries the genesis (version 1 of the machine policy) and the MACHINE link), `trustAnchors` (an array of at most
256 `sha256:` passkey key IDs that Portal lists for the owner), `rpId` (the WebAuthn relying party ID: the page's
`location.hostname`, a lowercase DNS name; passkey signatures must be for it, with origin `https://` + `rpId`),
`hostKeys` (the signed `hsulab.host-keys/1` envelope), `sshUser`, `sshCertificate`, `sshPublicKey`,
`noisePublicKey`, `cols`, `rows`, `term`, and the callbacks. The approval is checked before anything is dialed;
a bundle that does not verify, or pins another machine, is refused as `target_unverified`:

- `signHello(message)`, `noiseDH(peerPublic)`, `sshSign(data)`: WebCrypto operations; each returns a
  `Promise` of a `Uint8Array` or `ArrayBuffer`.
- `onData(bytes)`, `onState(state, detail?)`, `onLatency(ms)` (optional).

`onState` reports `connecting`, `connected`, then exactly once `closed` with a reason: `closed`, `network`,
`host_key`, `handshake`, `invalid_config`, `target_unverified`, or the relay's refusal code (close 4403, for example
`browser_key_closed` or `target_offline`). Input written before `connected` is kept up to 64 KiB, after
that up to 4 MiB may wait for the SSH window; a write that does not fit is dropped whole. The logic is in
`cmd/webterm/internal/core` and is tested on the host against an in-process relay, target and SSH server.

## Stability

Version `v0.x` is a pre-release. Wire messages only gain fields. A change that removes or renumbers
a field, or changes a canonical form or a signature rule, needs a new protocol version and ALPN.

### Change notes

- v0.19.0: `Policy.feed_seq` (field 2), the feed position of the policy item that accepted the version. A daemon that
  accepts the version clears its reductions with `Reduction.seq < feed_seq`, the reductions Connect cleared, live or
  during the Welcome replay. The `hsulab.portal-key-pin/1` document type, `AcceptPortalKeyPin`, its error code and its
  vectors are deleted (no user since v0.18.0).
- v0.18.0 (breaking, v0.x): `Envelope.directory_status` (field 17) and `Envelope.portal_key_pin` (field 36) are
  reserved, and the `DirectoryStatus` and `PortalKeyPin` messages are gone. The daemon trusts the Portal key set the
  Portal origin serves over TLS, so it reports no kid trust state and accepts no pins.
- v0.17.0 (additive): `Envelope.replay_complete` (field 39), `ReplayComplete { uint64 feed_seq = 1; }`, relay to
  daemon. The relay sends it at the end of the catch-up after every Welcome: every replayed frame (revocations,
  reductions, account removals, the policy, machine settings, routes, pending commands) comes before it, and the
  replay reflects every feed item up to `feed_seq`. A daemon that rebuilds state from the replay treats it as the
  end of the replay, instead of any other frame.
- v0.16.0 (breaking, v0.x): the requester proof has one form, a JSON object with no version member:
  `{"links": [...], "delegation"?: envelope, "terminal"?: envelope}`. A device (CLI key or machine) sends
  `{"links": [...]}`; a browser terminal adds `terminal` and, when a session key signed it, `delegation`.
  Removed: the v1 array form and `pkg/clientstream` `WriteProof` and `ReadProof`; use `WriteRequesterProof` and
  `ReadRequesterProof`. An explicit `null` for `terminal` or `delegation` is refused. New vectors:
  `requester-proof.json`. hsulab-cli, hsulabd and Connect move to this form in the same release.
- v0.15.0 (breaking, v0.x): machine reports are plain control frames. Removed: the signed
  `hsulab.machine-report/1` document (`pkg/policy` `SignMachineReport`, `VerifyMachineReport`,
  `MachineReport`, `TypeMachineReport`), its vectors (`machine-report.json`, `tools/genvectors/machinereport.go`),
  and the `Envelope.machine_report` field. Reserved: `Envelope` field 38 and name `machine_report`. The
  report frames listed above are the only report messages. The machine-report signature is gone, so a
  receiver trusts a report by the authenticated connection it arrives on.

## Development

Tooling is pinned with [mise](https://mise.jdx.dev) (`mise.toml`).

```sh
mise run check            # golangci-lint, go vet, go test -race, and generated-code check
mise run generate         # regenerate proto/gen with buf (proto/ changes)
mise run vectors          # regenerate testdata/vectors (ECDSA bytes change; run the tests after)
mise run webterm          # build the browser web terminal to dist/webterm
```

Protobuf code is generated with `buf` and the `protoc-gen-go` tool declared in `go.mod`. The
generated files are checked in and `mise run check` fails when they are stale.

## License

MIT. See `LICENSE`. The EFF Short Wordlist #1 used by `pkg/wordlist` is licensed separately under
CC BY 3.0 US; see `pkg/wordlist/NOTICE`.
