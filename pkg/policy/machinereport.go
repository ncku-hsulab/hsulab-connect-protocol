package policy

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
)

// TypeMachineReport is the `type` of a hsulab.machine-report/1 document: a report hsulabd makes about its machine, signed
// by the machine's Ed25519 key. The type is inside the signed payload, so a report is domain-separated from every other
// document the machine key signs (host keys, grant notices): a signature over one type never verifies as another.
const TypeMachineReport = "hsulab.machine-report/1"

// machineReportKinds are the kinds a machine may report. A kind outside this list is refused.
var machineReportKinds = map[string]bool{
	"inventory":              true,
	"directory_status":       true,
	"route_state":            true,
	"local_accounts":         true,
	"sshd_status":            true,
	"session":                true,
	"command_result":         true,
	"policy_result":          true,
	"account_removal_result": true,
	"audit":                  true,
	"daemon_hello":           true,
	"account_create_result":  true,
	"metrics":                true,
}

// MachineReport is hsulab.machine-report/1. Seq is strictly increasing per machine, and a verifier that keeps the last
// accepted Seq for each machine refuses a repeat or an older report. Verify itself is stateless, so that check is the
// caller's. Body is the report object, which is canonical JSON inside the signed payload.
type MachineReport struct {
	Type      string          `json:"type"`
	MachineID string          `json:"machineId"`
	Kind      string          `json:"kind"`
	Seq       uint64          `json:"seq"`
	IssuedAt  Timestamp       `json:"issuedAt"`
	Body      json.RawMessage `json:"body"`
}

// validate checks the fields of a report, independent of its signature.
func (r MachineReport) validate() error {
	if !uuidPattern.MatchString(r.MachineID) {
		return fail(CodeDocumentInvalid, "machine report machineId is not a UUID")
	}
	if !machineReportKinds[r.Kind] {
		return fail(CodeDocumentInvalid, "machine report kind %q is not a reportable kind", r.Kind)
	}
	if r.Seq < 1 {
		return fail(CodeDocumentInvalid, "machine report seq must be at least 1")
	}
	if r.IssuedAt.IsZero() {
		return fail(CodeDocumentInvalid, "machine report issuedAt is required")
	}
	body := bytes.TrimSpace(r.Body)
	if len(body) == 0 || body[0] != '{' || !json.Valid(body) {
		return fail(CodeDocumentInvalid, "machine report body must be a JSON object")
	}
	return nil
}

// SignMachineReport signs a report with the machine's Ed25519 key, which hsulabd holds. It sets the type to
// TypeMachineReport, so the type cannot be wrong, and it validates the report before signing. The payload is the
// canonical JCS form of the report, as VerifyMachineReport requires.
func SignMachineReport(r MachineReport, key PinnedKey, private ed25519.PrivateKey) (Envelope, error) {
	r.Type = TypeMachineReport
	if err := r.validate(); err != nil {
		return Envelope{}, err
	}
	payload, err := jcs.Marshal(r)
	if err != nil {
		return Envelope{}, err
	}
	sig, err := SignEd25519(key, private, payload)
	if err != nil {
		return Envelope{}, err
	}
	return NewEnvelope(payload, sig), nil
}

// VerifyMachineReport verifies a machine report signed by machineKey, the machine's pinned Ed25519 key. The type is
// checked before the signature, so a document of another type is refused as a type mismatch. The signature covers the
// whole canonical payload, so a changed body, kind, or seq is refused as a bad signature.
func (v Verifier) VerifyMachineReport(env Envelope, machineKey PinnedKey) (MachineReport, error) {
	if machineKey.Type != KeyTypeEd25519 {
		return MachineReport{}, fail(CodeKeyInvalid, "machine keys are Ed25519")
	}
	raw, err := decodePayloadBytes(env)
	if err != nil {
		return MachineReport{}, err
	}
	var r MachineReport
	if err := decodeStrict(raw, &r); err != nil {
		return MachineReport{}, fail(CodeDocumentInvalid, "machine report: %v", err)
	}
	if r.Type != TypeMachineReport {
		return MachineReport{}, fail(CodeDocumentTypeMismatch, "type %q", r.Type)
	}
	if err := r.validate(); err != nil {
		return MachineReport{}, err
	}
	if _, err := v.VerifyEnvelope(env, []PinnedKey{machineKey}); err != nil {
		return MachineReport{}, err
	}
	return r, nil
}
