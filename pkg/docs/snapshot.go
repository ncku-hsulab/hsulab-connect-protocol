package docs

import (
	"bytes"
	"errors"
	"maps"
	"net/netip"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/identity"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/mesh"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
)

// Trust is resolved locally from the enrolled owner and verified directory.
// The relay never selects a signing key.
type Trust struct {
	Machine func(id string, genesis []byte, key policy.PinnedKey) (identity.Authority, error)
	// MachineVersion optionally resolves the authority for just one policy.
	// It must reject missing approvals when required, including an omitted list.
	// current always comes from Machine, never from an earlier version.
	MachineVersion func(id string, env policy.Envelope, version uint64, approval []byte, current identity.Authority) (identity.Authority, error)
	Admins         identity.Authority
}

// Member pairs a verified machine with the key and lease for its handshake.
// Address is the server's assignment. A peer holds it only if the machine's
// own signed mesh key names the same address.
type Member struct {
	Policy  VerifiedPolicy
	Pin     policy.PinnedKey
	Address netip.Addr
}

// Snapshot is immutable once published. Heads also retain absent objects.
type Snapshot struct {
	Machines map[string]Member
	Groups   []VerifiedGroup
	Heads    map[string]Head
	// Refused holds why another machine was left out. Nothing connects to it, and its head is unchanged.
	Refused map[string]error
}

var errSnapshot = errors.New("invalid mesh directory")

func chain[T interface{ Head() Head }](raw [][]byte, old Head, verify func(policy.Envelope, Head) (T, error)) (T, error) {
	var v T
	if len(raw) == 0 || uint64(len(raw)) < old.Version {
		return v, errSnapshot
	}
	var head Head
	for _, b := range raw {
		env, err := policy.DecodeEnvelope(b)
		if err != nil {
			return v, err
		}
		canonical, err := env.Canonical()
		if err != nil || !bytes.Equal(canonical, b) {
			return v, errSnapshot
		}
		v, err = verify(env, head)
		if err != nil {
			return v, err
		}
		head = v.Head()
		if head.Version == old.Version && head != old {
			return v, errSnapshot
		}
	}
	return v, nil
}

// VerifyView validates the scoped snapshot before returning any update. A machine other than local whose own
// documents do not verify is left out on its own (Refused), so one machine never stops the others. A fault of the
// view itself, or of the local machine, refuses the whole view.
//
// Every version holds the complete rules and names the hash of the version before it, so the signature of the newest
// version covers the whole history. It is the only signature that is checked (PROTOCOL.md 12.35).
func VerifyView(view *controlv1.MeshView, local string, trust Trust, previous map[string]Head) (Snapshot, error) {
	var empty Snapshot
	if trust.Machine == nil || local == "" {
		return empty, errSnapshot
	}
	out := Snapshot{Machines: map[string]Member{}, Heads: map[string]Head{}, Refused: map[string]error{}}
	maps.Copy(out.Heads, previous)
	seenID, keys, names, ips := map[string]bool{}, map[string]bool{}, map[string]bool{}, map[netip.Addr]bool{}
	for _, m := range view.GetMachines() {
		id := m.GetMachineId()
		k, err := policy.NewEd25519Key(m.GetPublicKey())
		if err != nil || id == "" || keys[k.ID] || seenID[id] {
			return empty, errSnapshot
		}
		seenID[id], keys[k.ID] = true, true
		member, err := verifyMember(m, k, trust, previous["machine/"+id])
		if err != nil {
			if id == local {
				return empty, err
			}
			out.Refused[id] = err
			continue
		}
		name := member.Policy.Enrollment().Name
		if names[name] || ips[member.Address] {
			return empty, errSnapshot
		}
		names[name], ips[member.Address] = true, true
		out.Machines[id] = member
		out.Heads["machine/"+id] = member.Policy.Head()
	}
	if _, ok := out.Machines[local]; !ok {
		return empty, errSnapshot
	}
	seen := map[string]bool{}
	for _, g := range view.GetGroups() {
		id := g.GetGroupId()
		if id == "" || seen[id] {
			return empty, errSnapshot
		}
		seen[id] = true
		index := "group/" + id
		v, err := chain(g.GetDocuments(), previous[index], func(e policy.Envelope, h Head) (VerifiedGroup, error) {
			return VerifyGroup(e, trust.Admins, id, h)
		})
		if err != nil {
			return empty, err
		}
		out.Groups = append(out.Groups, v)
		out.Heads[index] = v.Head()
	}
	return out, nil
}

// pastVersion checks only that a version continues the hash chain. The signature of the newest version covers it, so
// who signed it, and what happened to that key since, does not matter.
func pastVersion(e policy.Envelope, id string, last Head) (VerifiedPolicy, error) {
	p, raw, err := decodePolicy(e)
	if err != nil {
		return VerifiedPolicy{}, err
	}
	if p.Type != PolicyType || p.Machine != id || !last.next(p.Version, p.PrevHash) {
		return VerifiedPolicy{}, errSnapshot
	}
	return VerifiedPolicy{doc: p, head: Head{p.Version, policy.HashBase64URL(raw)}}, nil
}

func verifyMember(m *controlv1.MeshMachine, k policy.PinnedKey, trust Trust, old Head) (Member, error) {
	id := m.GetMachineId()
	a, err := trust.Machine(id, m.GetGenesisPolicy(), k)
	if err != nil {
		return Member{}, err
	}
	approvals, newest := m.GetApprovals(), uint64(len(m.GetPolicies()))
	if len(approvals) != 0 && (trust.MachineVersion == nil || len(approvals) != len(m.GetPolicies())) {
		return Member{}, errSnapshot
	}
	v, err := chain(m.GetPolicies(), old, func(e policy.Envelope, h Head) (VerifiedPolicy, error) {
		if h.Version+1 < newest {
			return pastVersion(e, id, h)
		}
		authority := a
		if trust.MachineVersion != nil {
			var approval []byte
			if len(approvals) != 0 {
				approval = approvals[h.Version]
			}
			var err error
			authority, err = trust.MachineVersion(id, e, h.Version+1, approval, a)
			if err != nil {
				return VerifiedPolicy{}, err
			}
		}
		p, err := VerifyPolicy(e, authority, id, h)
		if err != nil {
			return p, err
		}
		if b := p.Enrollment(); b.KeyID != k.ID || !ValidEnrollment(b) {
			return p, errSnapshot
		}
		return p, nil
	})
	if err != nil {
		return Member{}, err
	}
	ip, ok := mesh.ParseNodeIP(m.GetAddress())
	if !ok {
		return Member{}, errSnapshot
	}
	return Member{v, k, ip}, nil
}
