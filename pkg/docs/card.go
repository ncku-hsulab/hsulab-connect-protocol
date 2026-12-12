package docs

import (
	"errors"
	"regexp"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/identity"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/mesh"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

const (
	// CardType identifies the owner's public machine enrollment.
	CardType = "hsulab.mesh-card/1"
	// InviteType identifies a destination's short-lived discovery hint.
	InviteType = "hsulab.mesh-invite/1"
)

// Card contains no grants, accounts, group memberships or genesis bundle.
type Card struct {
	Type       string     `json:"type"`
	Machine    string     `json:"machine"`
	Enrollment Enrollment `json:"enrollment"`
}

// Invite never authorizes traffic. The destination evaluates its own policy.
type Invite struct {
	Type        string           `json:"type"`
	Source      string           `json:"source"`
	Destination string           `json:"destination"`
	GrantID     string           `json:"grantId"`
	ExpiresAt   policy.Timestamp `json:"expiresAt"`
}

var machineLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,38}[a-z0-9])?$`)

// ValidEnrollment validates the shared signed fields. The caller must also
// check the machine identity, owner and lease against its own trust roots.
func ValidEnrollment(b Enrollment) bool {
	return b.KeyID != "" && machineLabel.MatchString(b.Name) && mesh.NodeIP(b.Address) &&
		(b.Kind == "LAB" || (b.Kind == "PERSONAL" && b.Owner != ""))
}

func machinePin(pin policy.PinnedKey) bool {
	key, err := policy.NewEd25519Key(pin.Public)
	return err == nil && pin.Type == key.Type && pin.ID == key.ID && pin.Session == nil
}

// VerifyCard requires an authority independently trusted for this machine's
// owner. A card cannot establish its own authority or carry private policy.
func VerifyCard(env policy.Envelope, owner identity.Authority, machine string, pin policy.PinnedKey) (Card, error) {
	c, _, err := openDurable[Card](env, owner)
	if err != nil {
		return Card{}, err
	}
	if !machinePin(pin) || c.Type != CardType || machine == "" || c.Machine != machine || c.Enrollment.KeyID != pin.ID || !ValidEnrollment(c.Enrollment) {
		return Card{}, errors.New("invalid machine card")
	}
	return c, nil
}

// VerifyInvite checks a destination-signed hint against a transport binding
// already verified with that destination's pinned machine key. Never infer
// either endpoint, the intended grant or the signer from an unverified hint.
func VerifyInvite(env policy.Envelope, pin policy.PinnedKey, binding mesh.Binding, source, grantID string, now time.Time) (Invite, error) {
	if !machinePin(pin) || !binding.Valid(now) || grantID == "" || source == "" || source == binding.Node() {
		return Invite{}, errors.New("invalid invite scope")
	}
	d, _, err := identity.Open[Invite](env, identity.Authority{Keys: []policy.PinnedKey{pin}})
	if err != nil {
		return Invite{}, err
	}
	if d.Type != InviteType || d.Source != source || d.Destination != binding.Node() || d.GrantID != grantID ||
		!now.Before(d.ExpiresAt.Time) || d.ExpiresAt.After(binding.Expires()) {
		return Invite{}, errors.New("invalid mesh invite")
	}
	return d, nil
}
