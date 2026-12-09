package policy

import (
	"testing"
	"time"
)

const (
	authMachine = "7d1f4c52-3a8e-4b6d-9c21-5e0a8f2b9d10"
	authUserA   = "5a9e2b41-0c7d-4f3e-8b65-1d2c3e4f5a60"
	authUserB   = "0b6e8a2c-1d3f-4e5a-9b7c-8d9e0f1a2b3c"
	authAdmin   = "c1d2e3f4-0a1b-4c2d-8e3f-4a5b6c7d8e9f"
)

// authState is a version-3 state whose authority is a user (kind PERSONAL) or the lab (kind LAB, owner = admin).
func authState(kind, owner string) MachineState {
	return MachineState{Version: 3, Kind: kind, OwnerUserID: owner, HeadHash: "head", Signers: []SignerChain{{UserID: owner, RootKeyID: "sha256:aa"}}}
}

// authDoc is version 4 with the given authority and signer users.
func authDoc(kind, owner string, signers ...string) MachinePolicy {
	doc := MachinePolicy{
		MachineID: authMachine, Kind: kind, OwnerUserID: owner, Version: 4,
		IssuedAt: NewTimestamp(time.Date(2026, 12, 9, 9, 0, 0, 0, time.UTC)),
	}
	for _, s := range signers {
		doc.Signers = append(doc.Signers, SignerChain{UserID: s, RootKeyID: "sha256:aa"})
	}
	return doc
}

// changeTo declares the authority change of doc to its own authority.
func changeTo(doc MachinePolicy) MachinePolicy {
	to := authorityOf(doc.Kind, doc.OwnerUserID)
	doc.AuthorityChange = &AuthorityChange{To: to}
	return doc
}

func TestCheckAuthorityRules(t *testing.T) {
	userA := authState("PERSONAL", authUserA)
	lab := authState("LAB", authAdmin)
	cases := []struct {
		name          string
		state         MachineState
		doc           MachinePolicy
		machineSigned bool
		wantAccept    bool
		wantCode      string
	}{
		{"same authority, no change", userA, authDoc("PERSONAL", authUserA, authUserA), false, false, ""},
		{"same authority with a change record", userA, changeTo(authDoc("PERSONAL", authUserA, authUserA)), false, false, CodeAuthorityInvalid},
		{"authority changed without a change record", userA, authDoc("PERSONAL", authUserB, authUserB), false, false, CodeOwnerMismatch},
		{"user to lab, signed by the current signers", userA, changeTo(authDoc("LAB", authAdmin, authUserA)), false, false, ""},
		{"user to user needs the new user's acceptance", userA, changeTo(authDoc("PERSONAL", authUserB, authUserB)), false, true, ""},
		{"user to user with the old chain still signing", userA, changeTo(authDoc("PERSONAL", authUserB, authUserA, authUserB)), false, false, CodeAuthorityInvalid},
		{"change names the wrong target", userA, func() MachinePolicy {
			d := authDoc("PERSONAL", authUserB, authUserB)
			d.AuthorityChange = &AuthorityChange{To: Authority{Type: "lab"}}
			return d
		}(), false, false, CodeAuthorityInvalid},
		{"lab to user: one admin signs, the user accepts", lab, changeTo(authDoc("PERSONAL", authUserB, authUserB)), false, true, ""},
		{"lab to user with an admin still in the signer set", lab, changeTo(authDoc("PERSONAL", authUserB, authAdmin, authUserB)), false, false, CodeAuthorityInvalid},
		{"lab owner change without a change of kind", lab, authDoc("LAB", authUserB, authAdmin), false, false, CodeOwnerMismatch},
		{"local reset to a new user needs no acceptance", userA, changeTo(authDoc("PERSONAL", authUserB, authUserB)), true, false, ""},
		{"local reset to the lab", userA, changeTo(authDoc("LAB", authAdmin, authUserA)), true, false, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			needAccept, err := c.state.checkAuthority(c.doc, c.machineSigned)
			if got := CodeOf(err); got != c.wantCode {
				t.Fatalf("code %q (%v), want %q", got, err, c.wantCode)
			}
			if err == nil && needAccept != c.wantAccept {
				t.Fatalf("needAcceptance %v, want %v", needAccept, c.wantAccept)
			}
		})
	}
}

func TestCheckAuthorityGenesisAndMissingAuthority(t *testing.T) {
	if _, err := (MachineState{}).checkAuthority(authDoc("PERSONAL", authUserA, authUserA), false); err != nil {
		t.Fatalf("genesis rejected: %v", err)
	}
	if CodeOf(errOfAuth(MachineState{}.checkAuthority(changeTo(authDoc("PERSONAL", authUserA, authUserA)), false))) != CodeAuthorityInvalid {
		t.Fatal("genesis with a change accepted")
	}
	if _, err := (MachineState{Version: 2, OwnerUserID: authUserA}).checkAuthority(authDoc("PERSONAL", authUserA, authUserA), false); CodeOf(err) != CodeAuthorityInvalid {
		t.Fatalf("state without kind accepted: %v", err)
	}
}

func errOfAuth(_ bool, err error) error { return err }

func TestOfferHashIgnoresAcceptance(t *testing.T) {
	doc := changeTo(authDoc("PERSONAL", authUserB, authUserB))
	bare, err := OfferHash(doc)
	if err != nil {
		t.Fatal(err)
	}
	doc.AuthorityChange.Acceptance = &Envelope{Payload: "eyJ9", Signatures: []Signature{{Type: "ed25519", KeyID: "sha256:00"}}}
	withAcc, err := OfferHash(doc)
	if err != nil {
		t.Fatal(err)
	}
	if bare != withAcc {
		t.Fatal("the offer hash depends on the acceptance it is signed into")
	}
	doc.OwnerUserID = authAdmin
	if other, _ := OfferHash(doc); other == bare {
		t.Fatal("the offer hash ignores the new owner")
	}
}

func TestAuthorityChangeFieldsValidated(t *testing.T) {
	if err := validAuthorityChange(&AuthorityChange{To: Authority{Type: "guest"}}); CodeOf(err) != CodeAuthorityInvalid {
		t.Fatalf("unknown type accepted: %v", err)
	}
	if err := validAuthorityChange(&AuthorityChange{To: Authority{Type: "user", UserID: "x"}}); CodeOf(err) != CodeAuthorityInvalid {
		t.Fatalf("bad user accepted: %v", err)
	}
	if err := validAuthorityChange(&AuthorityChange{To: Authority{Type: "lab"}}); CodeOf(err) != CodeAuthorityInvalid {
		t.Fatalf("lab without a recorded owner accepted: %v", err)
	}
	if err := validAuthorityChange(&AuthorityChange{To: Authority{Type: "lab", UserID: authAdmin}}); err != nil {
		t.Fatalf("lab with a recorded owner rejected: %v", err)
	}
	if err := validAuthorityChange(nil); err != nil {
		t.Fatalf("absent change rejected: %v", err)
	}
}

func TestHighRiskOwnerAndKindChange(t *testing.T) {
	prev := authDoc("PERSONAL", authUserA, authUserA)
	if !HighRisk(&prev, authDoc("PERSONAL", authUserB, authUserB)) {
		t.Fatal("owner change is not high risk")
	}
	if !HighRisk(&prev, authDoc("LAB", authAdmin, authUserA)) {
		t.Fatal("kind change is not high risk")
	}
}
