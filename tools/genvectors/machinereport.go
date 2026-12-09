package main

import (
	"encoding/json"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// ---- machine reports (hsulab.machine-report/1) ----
//
// A machine report is signed by the machine's Ed25519 key, which the verifier pins. The vectors sign with the real
// SignMachineReport. The malformed ones are built by hand, because SignMachineReport refuses them.

const machineReportMachineID = "3f1c2b7a-9d4e-4f60-8a2b-5c6d7e8f9a0b"

type machineReportCase struct {
	Name     string              `json:"name"`
	Envelope policy.Envelope     `json:"envelope"`
	Expect   machineReportExpect `json:"expect"`
}

type machineReportExpect struct {
	Accept bool   `json:"accept,omitempty"`
	Reject string `json:"reject,omitempty"`
	Kind   string `json:"kind,omitempty"`
	Seq    uint64 `json:"seq,omitempty"`
}

type machineKeyJSON struct {
	ID        string `json:"id"`
	Type      string `json:"type"`
	PublicKey string `json:"publicKey"`
}

type machineReportFile struct {
	Format     string              `json:"format"`
	Suite      string              `json:"suite"`
	MachineKey machineKeyJSON      `json:"machineKey"`
	Cases      []machineReportCase `json:"cases"`
}

func machineReportVectors() machineReportFile {
	machine := ed25519Key("machine report key")
	intruder := ed25519Key("machine report intruder")
	at := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)

	report := func(kind string, seq uint64, body string) policy.MachineReport {
		return policy.MachineReport{
			Type: policy.TypeMachineReport, MachineID: machineReportMachineID, Kind: kind,
			Seq: seq, IssuedAt: policy.NewTimestamp(at), Body: json.RawMessage(body),
		}
	}
	// signedBy signs r by hand, without the checks SignMachineReport makes, for the malformed vectors.
	signedBy := func(k keyPair, r policy.MachineReport) policy.Envelope {
		payload := mustJSON(r)
		sig, err := policy.SignEd25519(k.pin, k.ed, payload)
		must(err)
		return policy.NewEnvelope(payload, sig)
	}

	hello, err := policy.SignMachineReport(policy.MachineReport{
		MachineID: machineReportMachineID, Kind: "daemon_hello", Seq: 1, IssuedAt: policy.NewTimestamp(at),
		Body: json.RawMessage(`{"daemonVersion":"0.11.2","appliedPolicyVersion":5}`),
	}, machine.pin, machine.ed)
	must(err)
	accountCreate, err := policy.SignMachineReport(policy.MachineReport{
		MachineID: machineReportMachineID, Kind: "account_create_result", Seq: 2, IssuedAt: policy.NewTimestamp(at),
		Body: json.RawMessage(`{"confirmationId":"c1","ok":true}`),
	}, machine.pin, machine.ed)
	must(err)
	metrics, err := policy.SignMachineReport(policy.MachineReport{
		MachineID: machineReportMachineID, Kind: "metrics", Seq: 3, IssuedAt: policy.NewTimestamp(at),
		Body: json.RawMessage(`{"cpuPermille":125,"memoryUsedMiB":2048}`),
	}, machine.pin, machine.ed)
	must(err)
	valid, err := policy.SignMachineReport(report("inventory", 7, `{"hosts":3}`), machine.pin, machine.ed)
	must(err)
	wrongKey, err := policy.SignMachineReport(report("inventory", 7, `{"hosts":3}`), intruder.pin, intruder.ed)
	must(err)
	altBody, err := policy.SignMachineReport(report("inventory", 7, `{"hosts":4}`), machine.pin, machine.ed)
	must(err)
	// The original signature over a changed body.
	tampered := policy.Envelope{Payload: altBody.Payload, Signatures: valid.Signatures}

	hostKeysType := report("inventory", 7, `{"hosts":3}`)
	hostKeysType.Type = policy.TypeHostKeys

	return machineReportFile{
		Format: formatName,
		Suite:  "machine-report",
		MachineKey: machineKeyJSON{
			ID:        machine.pin.ID,
			Type:      policy.KeyTypeEd25519,
			PublicKey: policy.EncodeBase64URL(machine.pin.Public),
		},
		Cases: []machineReportCase{
			{
				Name: "accepted: an inventory report signed by the machine key", Envelope: valid,
				Expect: machineReportExpect{Accept: true, Kind: "inventory", Seq: 7},
			},
			{
				Name: "accepted: a daemon_hello report sent on connect", Envelope: hello,
				Expect: machineReportExpect{Accept: true, Kind: "daemon_hello", Seq: 1},
			},
			{
				Name: "accepted: an account_create_result report", Envelope: accountCreate,
				Expect: machineReportExpect{Accept: true, Kind: "account_create_result", Seq: 2},
			},
			{
				Name: "accepted: a metrics report", Envelope: metrics,
				Expect: machineReportExpect{Accept: true, Kind: "metrics", Seq: 3},
			},
			{
				Name: "rejected: a report signed by another key", Envelope: wrongKey,
				Expect: machineReportExpect{Reject: policy.CodeSignerNotInPreviousSet},
			},
			{
				Name: "rejected: a body changed after signing", Envelope: tampered,
				Expect: machineReportExpect{Reject: policy.CodeSignatureInvalid},
			},
			{
				Name: "rejected: a host-keys document signed by the machine key, not a machine report", Envelope: signedBy(machine, hostKeysType),
				Expect: machineReportExpect{Reject: policy.CodeDocumentTypeMismatch},
			},
			{
				Name: "rejected: a kind that is not reportable", Envelope: signedBy(machine, report("shell", 7, `{}`)),
				Expect: machineReportExpect{Reject: policy.CodeDocumentInvalid},
			},
			{
				Name: "rejected: seq 0", Envelope: signedBy(machine, report("inventory", 0, `{}`)),
				Expect: machineReportExpect{Reject: policy.CodeDocumentInvalid},
			},
			{
				Name: "rejected: a body that is not a JSON object", Envelope: signedBy(machine, report("inventory", 7, `[1,2]`)),
				Expect: machineReportExpect{Reject: policy.CodeDocumentInvalid},
			},
		},
	}
}
