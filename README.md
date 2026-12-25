# hsulab-connect-protocol

The HsuLab Connect wire protocol as Go packages: everything the `hsulab` CLI, its `hsulabd` machine daemon
([hsulab-cli](https://github.com/ncku-hsulab/hsulab-cli)) and the Connect service
([hsulab-connect](https://github.com/ncku-hsulab/hsulab-connect)) must agree on byte for byte. It has no server, no
database and no network listener. The protocol itself, its limits and its decisions are specified in Connect's
[docs/PROTOCOL.md](https://github.com/ncku-hsulab/hsulab-connect/blob/main/docs/PROTOCOL.md).

## Signed documents

| Package | Contents |
|---|---|
| `pkg/jcs` | RFC 8785 JSON Canonicalization, integer subset (magnitude at most 2^53−1; no fractions or exponents), used before every signature |
| `pkg/policy` | Signed envelopes; Ed25519 and WebAuthn verification; the machine-policy chain, device chain, Passkey chain roots, enrollment approval, handover, account removal, session keys, terminal keys and key revocations; the requester proof |

- Every document type is in the signed bytes, so a signature for one type cannot be presented as another. A Passkey
  signs `base64url(SHA-256(document))` as its WebAuthn challenge ([docs/WEBAUTHN-CHALLENGE.md](docs/WEBAUTHN-CHALLENGE.md)).
- Unknown fields, duplicate keys and trailing data are refused; verifiers re-canonicalize and refuse any byte
  difference.
- The requester proof is one JSON object, `{"links": [...], "delegation"?: envelope, "terminal"?: envelope}`. A device
  sends its chain links; a browser terminal adds its terminal key and, when a session key signed it, the delegation.
- Machine reports are not signed documents: they are plain control frames, authenticated by the machine's mTLS
  connection. SSH host keys (`hsulab.host-keys/1`) and grant notices stay signed by the machine key.
- Error codes are stable strings (`pkg/policy/errors.go`); callers log codes, never payloads or key material.

## Streams and transports

| Package | Contents |
|---|---|
| `pkg/noise` | Noise IK (`Noise_IK_25519_ChaChaPoly_BLAKE2s`) handshake and transport encryption over one stream; the static key may be held outside the process (WebCrypto) |
| `pkg/clientstream` | Client side of a data stream over any `io.ReadWriteCloser`: `StreamHeader` and requester-proof framing, the Noise prologue, the relay's browser challenge and hello, and the open sequences for a device and a browser terminal |
| `pkg/transport` | Client side of the `hsulab-connect/1` transports: QUIC, TLS 1.3 over TCP with yamux, WebSocket with yamux, and the WebSocket tunnel for TLS-inspecting proxies (the relay's TLS 1.3 inside the WebSocket, verified only against the embedded tunnel CA). QUIC starts first, TCP 300 ms later, WebSocket 300 ms after that, the tunnel 300 ms after the WebSocket when the target names one; the first to connect wins. QUIC and TCP each have 3 s from their own start. Both WebSocket kinds have 20 s from their own start to allow for proxy CONNECT, outer TLS and the HTTP upgrade, and inner TLS for the tunnel. TLS-inspecting egress can add upstream handshakes and WAN round trips. The race stops as soon as a transport connects or all attempts finish. The winner is remembered per network, and QUIC is re-probed every 5 minutes after a fallback. Also path upgrades and reconnect backoff |
| `proto/hsulab/connect/v1` | `control.proto`: control and data stream messages, with generated Go in `proto/gen`. Report frames (`Hello` as `daemon_hello`, `Inventory`, `Metrics`, `RouteState`, `CommandResult`, `PolicyResult`, `LocalAccounts`, `AccountRemovalResult`, `AccountCreateResult`, `SshdStatus`) carry no signature; `HostKeys` and `GrantNoticeOut` keep theirs. `ReplayComplete` ends the relay's catch-up after every Welcome, and `Policy.feed_seq` tells the daemon which reductions a version clears |

## Web terminal

`cmd/webterm` is the browser web terminal, Go compiled to WebAssembly: relay hello, Noise and SSH end to end to the
machine, with its keys in WebCrypto through callbacks. Portal, Connect and the relay see only ciphertext. Before
dialing it verifies the machine's signed enrollment bundle against the owner's Passkey key IDs and pins the
machine's signed host keys.

### JavaScript API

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
`memberKeys` (optional: the `memberKeys` array of Portal's `GET /api/v1/connect-bridge/stream-keys`, at most 256
`{kty: "OKP", crv: "Ed25519", x, kid}`; without it an owner's chain with a Passkey that Portal added is refused),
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

## Fingerprint words

`pkg/wordlist` renders the six-word fingerprints people compare when enrolling a machine by code (EFF Short
Wordlist #1, see `pkg/wordlist/NOTICE`).

## Test vectors

`testdata/vectors` holds deterministic, test-only vectors for JCS, the device chain, policy chains, Passkey roots,
enrollment approval, session and terminal keys, key revocations, account removal and the requester proof. The
TypeScript dashboard in Portal checks the same expectations. `tools/genvectors` regenerates them (`mise run
vectors`). Their keys are derived from public labels and authorize nothing.

## Security

The security design these packages implement, with its threat model and accepted risks, is in the
[HsuLab security whitepaper](https://github.com/ncku-hsulab/hsulab-connect/blob/main/docs/SECURITY-WHITEPAPER.en.md)
([繁體中文](https://github.com/ncku-hsulab/hsulab-connect/blob/main/docs/SECURITY-WHITEPAPER.md)). Report
vulnerabilities privately: see [SECURITY.md](SECURITY.md).

## Stability

Version `v0.x` is a pre-release. Wire messages only gain fields. A change that removes or renumbers a field, or
changes a canonical form or a signature rule, needs a new protocol version, and the CLI, the daemon and Connect move
to it in the same release.

### Connect 2 preview

The additive preview uses `MeshView` (control field 40) and `KIND_MESH` (stream kind 5).
It does not activate networking on a machine. Consumers verify directory chains
against locally trusted signers before opening a stream. Owners sign durable
policies with a Passkey or CLI device key. A browser session delegation is temporary
and cannot sign a stored chain. Machine cards and destination invites omit the
private policy and never grant access on their own.

`MeshMachine.approvals` (field 5) pairs each LAB policy with its Portal
receipt in version order. After validating enrollment with `Trust.Machine`,
use `Trust.MachineVersion` to verify each required receipt against its exact
policy and resolve the signer for that version only. The callback receives
nil if the list is omitted and must reject missing LAB receipts. Supplying
receipts without a callback or with a different count rejects the snapshot.
Policy signatures and hash continuity are checked independently.

`MeshView.edges` (field 4) carries dedicated service identities. Each `MeshEdge`
has a `kind` and Portal's mesh-edge JSON in `signer_proof`. Verify the proof
against Portal's trusted signing keys and the expected service kind before
passing its Ed25519 pin to `mesh.VerifyEdgeKey`. The signed node name must
match that kind. The gateway uses `10.77.0.2` and the web terminal uses
`10.77.0.3` (`web-terminal`). Neither address is valid for an ordinary
machine. The service binding still requires a local grant, and web terminal
logins still require the browser's terminal proof and SSH account checks.

Both services use the existing control connection. The gateway identifies
itself in `Hello.kind` as `CLIENT_KIND_GATEWAY` (3) and the web terminal as
`CLIENT_KIND_WEB_TERMINAL` (4). Check `MeshNeighbor.machine_id` (field 9)
against the verified machine card. Only the gateway receives its own
`routes` (field 10), each with a route ID, service and port. The web terminal
receives no routes. These hints do not grant access.

- `pkg/docs` verifies policy and group history, leases, cards and invitation scope.
- `pkg/identity` opens canonical envelopes under independently pinned keys or chains.
- `pkg/mesh` verifies transport keys and one-time probes and frames datagrams.
- `pkg/authz` evaluates visibility, status-only access, grants and account restrictions.
  DialGrant is a discovery hint. Check the authenticated binding on each packet and
  require a separate certificate and account check for SSH.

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

### Live mesh traffic

An authenticated relay requests two-second per-peer measurements with MetricsMode.mesh_watch while a network map is watched. The reporter is the authenticated carrier. A peer is a machine UUID, gateway or web-terminal. Counters are byte totals for this link lifetime and rates are bytes per second. Path is the last successful send route (lan, direct, relay or unknown). These measurements are advisory, never authorize a connection, and must not enter the historical metrics ring. Old clients omit the field. No endpoint addresses, packet data or SSH principals are included.
