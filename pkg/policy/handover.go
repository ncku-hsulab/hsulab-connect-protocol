package policy

import (
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
)

// TypeAuthorityAccept is the `type` of the acceptance a new user authority signs (PROTOCOL.md 12.1b).
const TypeAuthorityAccept = "hsulab.machine-authority-accept/1"

// Authority is who controls a machine: one Portal user, or the laboratory (the current administrators). It is the
// single source of a machine's kind and owner: LAB is the lab authority and PERSONAL is a user authority; the
// userId is the document's ownerUserId in both cases (for a lab it is the recorded administrator with no rights).
// Only a change-authority operation moves it (PROTOCOL.md 12.1b).
type Authority struct {
	Type   string `json:"type"` // "user" or "lab"
	UserID string `json:"userId,omitempty"`
}

// AuthorityChange is the one operation that changes a machine's authority (PROTOCOL.md 12.1b). It is carried by a
// machine-policy/1 version whose authority differs from the previous version; that version is signed by any one
// current signer (the ordinary rule). A user target takes effect only once the user has accepted: Acceptance is
// the user's signature over the version itself. The lab target needs no acceptance.
type AuthorityChange struct {
	To         Authority `json:"to"`
	Acceptance *Envelope `json:"acceptance,omitempty"`
}

// AuthorityAccept is the payload a user authority signs. OfferHash is the hash of the version's canonical form
// without its acceptance, so the new owner accepts exactly the contents shown to them.
type AuthorityAccept struct {
	Type        string    `json:"type"`
	MachineID   string    `json:"machineId"`
	Version     uint64    `json:"version"`
	PrevHash    string    `json:"prevHash"`
	OfferHash   string    `json:"offerHash"`
	OwnerUserID string    `json:"ownerUserId"`
	AcceptedAt  Timestamp `json:"acceptedAt"`
}

// authorityOf is the authority a version (or state) names: the kind and its owner. For a lab machine the owner is the
// recorded administrator who has no rights of its own (Connect), but it is still part of the tuple, so it cannot
// change without an authority change.
func authorityOf(kind, ownerUserID string) Authority {
	if kind == "LAB" {
		return Authority{Type: "lab", UserID: ownerUserID}
	}
	return Authority{Type: "user", UserID: ownerUserID}
}

// OfferHash is the hash the acceptance signs: the canonical document with the acceptance removed.
func OfferHash(doc MachinePolicy) (string, error) {
	offer := doc
	if doc.AuthorityChange != nil {
		c := *doc.AuthorityChange
		c.Acceptance = nil
		offer.AuthorityChange = &c
	}
	raw, err := jcs.Marshal(offer)
	if err != nil {
		return "", fail(CodeDocumentInvalid, "machine policy: %v", err)
	}
	return HashBase64URL(raw), nil
}

// checkAuthority decides whether doc may change the authority of s. needAcceptance reports that a user target
// must still accept the version. machineSigned marks the local reset (signed by the machine key): the machine's
// own root decides, so any target is accepted without a user acceptance. The rule is one, for every change:
// the change must be declared, must name the authority the version actually has, and a user target must sign
// its own acceptance (checked by verifyAuthorityAccept).
func (s MachineState) checkAuthority(doc MachinePolicy, machineSigned bool) (bool, error) {
	if s.Version == 0 {
		if doc.AuthorityChange != nil {
			return false, fail(CodeAuthorityInvalid, "genesis carries no authority change")
		}
		return false, nil
	}
	if s.Kind == "" {
		return false, fail(CodeAuthorityInvalid, "machine state has no authority")
	}
	current := authorityOf(s.Kind, s.OwnerUserID)
	next := authorityOf(doc.Kind, doc.OwnerUserID)
	if current == next {
		if doc.AuthorityChange != nil {
			return false, fail(CodeAuthorityInvalid, "authority change without a change of authority")
		}
		return false, nil
	}
	c := doc.AuthorityChange
	if c == nil {
		return false, fail(CodeOwnerMismatch, "authority changed without an authority change")
	}
	if c.To != next {
		return false, fail(CodeAuthorityInvalid, "authority change does not name the new authority")
	}
	if machineSigned {
		return false, nil
	}
	if next.Type == "lab" {
		// Moving to the lab: the current signers sign it. Lab signers are the administrators, computed by Connect.
		return false, nil
	}
	// A user target: its chain must be the entire signer set, and the user must accept.
	for _, sc := range doc.Signers {
		if sc.UserID != next.UserID {
			return false, fail(CodeAuthorityInvalid, "a user authority is signed by that user's chain only")
		}
	}
	return true, nil
}

// verifyAuthorityAccept checks the user's signature over the exact offer. It must come from a device of the new
// user's chain (the proposed signers of doc), bind the previous head, and name the new user.
func verifyAuthorityAccept(v Verifier, doc MachinePolicy, s MachineState, now time.Time) error {
	acc := doc.AuthorityChange.Acceptance
	if acc == nil {
		return fail(CodeAuthorityNotAccepted, "the new owner has not accepted the change of authority")
	}
	payload, _, err := v.verifySigners(*acc, doc.Signers, s.RevokedKeys, nil, now)
	if err != nil {
		return err
	}
	var a AuthorityAccept
	if err := decodeStrict(payload, &a); err != nil {
		return fail(CodeAuthorityInvalid, "authority acceptance: %v", err)
	}
	if a.Type != TypeAuthorityAccept {
		return fail(CodeAuthorityInvalid, "acceptance type %q", a.Type)
	}
	want, err := OfferHash(doc)
	if err != nil {
		return err
	}
	if a.MachineID != doc.MachineID || a.Version != doc.Version || a.PrevHash != s.HeadHash ||
		a.OwnerUserID != doc.OwnerUserID || a.OfferHash != want || a.AcceptedAt.IsZero() {
		return fail(CodeAuthorityNotAccepted, "the acceptance does not match this change of authority")
	}
	return nil
}

// validAuthorityChange checks the fields that do not depend on signatures.
func validAuthorityChange(c *AuthorityChange) error {
	if c == nil {
		return nil
	}
	if c.To.Type != "lab" && c.To.Type != "user" {
		return fail(CodeAuthorityInvalid, "authority type %q", c.To.Type)
	}
	if !uuidPattern.MatchString(c.To.UserID) {
		return fail(CodeAuthorityInvalid, "authority needs the owner's UUID userId")
	}
	return nil
}
