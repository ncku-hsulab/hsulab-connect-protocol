# WebAuthn challenge format (decision)

Status: decided. The challenge format stays as it is.

## Decision

A passkey assertion in this protocol signs `base64url(SHA-256(payload))`, and the payload is the canonical JSON of the
document. The check is in `pkg/policy/webauthn.go` (`verifyWebAuthn`): the challenge must equal that hash, and the
payload carries its own `type` (for example `hsulab.key-revocation/1` or `hsulab.account-removal/1`). The verifier reads
the type from the signed bytes, so an assertion made for one document type cannot be presented as another.

We do not add a type prefix or domain tag to the challenge.

## Why

- The payload already binds the document type inside the signed bytes. A second binding in the challenge would not be
  checked by anyone that does not already check the payload.
- A relying party (Portal) that is compromised can serve the signing code. It can then ask the passkey to sign any
  payload, under any challenge format. No challenge layout stops that, so changing the format would not change the
  threat it is meant for.
- Changing the challenge would invalidate every existing signature and every vector in `testdata/vectors/`.

## What this does not cover

Protection against a compromised relying party comes from the verifier side: pinned chains, the Passkey rules for revocations and administrators,
the high-risk window for session keys, and the verifier's own clock. Those are checked whatever the challenge says.
