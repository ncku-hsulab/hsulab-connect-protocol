package policy_test

import (
	"testing"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// machineReportVectorFile is testdata/vectors/machine-report.json (hsulab.machine-report/1).
type machineReportVectorFile struct {
	Format     string `json:"format"`
	Suite      string `json:"suite"`
	MachineKey struct {
		ID        string `json:"id"`
		Type      string `json:"type"`
		PublicKey string `json:"publicKey"`
	} `json:"machineKey"`
	Cases []struct {
		Name     string          `json:"name"`
		Envelope policy.Envelope `json:"envelope"`
		Expect   struct {
			Accept bool   `json:"accept"`
			Reject string `json:"reject"`
			Kind   string `json:"kind"`
			Seq    uint64 `json:"seq"`
		} `json:"expect"`
	} `json:"cases"`
}

// TestMachineReportVectors verifies every machine-report vector against the pinned machine key.
func TestMachineReportVectors(t *testing.T) {
	var file machineReportVectorFile
	loadVectors(t, "machine-report.json", &file)
	if file.Suite != "machine-report" {
		t.Fatalf("suite %q", file.Suite)
	}
	pub, err := policy.DecodeBase64URL(file.MachineKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	machine := policy.PinnedKey{ID: file.MachineKey.ID, Type: file.MachineKey.Type, Public: pub}
	v := policy.Verifier{RPID: "portal.hsulab.net", Origins: []string{"https://portal.hsulab.net"}}
	for _, c := range file.Cases {
		t.Run(c.Name, func(t *testing.T) {
			report, err := v.VerifyMachineReport(c.Envelope, machine)
			if !c.Expect.Accept {
				if got := policy.CodeOf(err); got != c.Expect.Reject {
					t.Fatalf("code %q (%v), want %q", got, err, c.Expect.Reject)
				}
				return
			}
			if err != nil {
				t.Fatalf("rejected: %v", err)
			}
			if report.Kind != c.Expect.Kind || report.Seq != c.Expect.Seq {
				t.Fatalf("kind %q seq %d, want %q %d", report.Kind, report.Seq, c.Expect.Kind, c.Expect.Seq)
			}
		})
	}
}
