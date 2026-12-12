package docs

import (
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"slices"
	"unicode/utf8"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/identity"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// GroupCommitmentType identifies the administrator's signed group commitment.
const GroupCommitmentType = "hsulab.mesh-group-commitment/1"

var errGroupProof = errors.New("invalid mesh group proof")

// GroupSalts is private alongside the full Group. Members maps each machine
// ID to its own 32-byte unpadded base64url salt.
type GroupSalts struct {
	Name    string            `json:"name"`
	Members map[string]string `json:"members"`
}

// GroupCommitment is the complete JCS signing input. PrevHash refers to the
// preceding commitment's JCS SHA-256 digest, not the private Group.
type GroupCommitment struct {
	Type        string `json:"type"`
	GroupID     string `json:"groupId"`
	Version     uint64 `json:"version"`
	PrevHash    string `json:"prevHash,omitempty"`
	NameHash    string `json:"nameHash"`
	MembersRoot string `json:"membersRoot"`
}

// GroupStep locates a sibling digest to the left or right of the running hash.
type GroupStep struct {
	Hash string `json:"hash"`
	Left bool   `json:"left"`
}

// GroupLeafProof opens one machine's membership, with siblings in leaf-to-root order.
type GroupLeafProof struct {
	MachineID string      `json:"machineId"`
	Salt      string      `json:"salt"`
	Path      []GroupStep `json:"path"`
}

// PairProof discloses only the two requested members, their inclusion paths
// and the signed commitment. It never contains a device chain or group name.
type PairProof struct {
	Commitment GroupCommitment    `json:"commitment"`
	Signatures []policy.Signature `json:"signatures"`
	Source     GroupLeafProof     `json:"source"`
	Target     GroupLeafProof     `json:"target"`
}

func validGroupHeader(id string, version uint64, prev string) bool {
	return id != "" && utf8.ValidString(id) && version > 0 && version <= jcs.MaxSafeInteger &&
		((version == 1 && prev == "") || (version > 1 && validDigest(prev)))
}

func validPrivateGroup(g Group) bool {
	return g.Type == GroupType && validGroupHeader(g.GroupID, g.Version, g.PrevHash) &&
		g.Name != "" && utf8.ValidString(g.Name) && g.Members != nil && distinct(g.Members) &&
		len(g.Signers) != 0 && distinct(g.Signers)
}

// NewGroupSalts creates independent random salts. Generate fresh salts on
// every edit, even for unchanged members, to avoid linking hidden subtrees.
func NewGroupSalts(g Group) (GroupSalts, error) {
	if !validPrivateGroup(g) {
		return GroupSalts{}, errGroupProof
	}
	random := func() string {
		var b [sha256.Size]byte
		rand.Read(b[:])
		return policy.EncodeBase64URL(b[:])
	}
	salts := GroupSalts{Name: random(), Members: make(map[string]string, len(g.Members))}
	for _, id := range g.Members {
		salts.Members[id] = random()
	}
	return salts, nil
}

func groupDigest(fields map[string]string) (string, error) {
	raw, err := jcs.Marshal(fields)
	if err != nil {
		return "", err
	}
	return policy.HashBase64URL(raw), nil
}

func memberDigest(id, salt string) (string, error) {
	if id == "" || !utf8.ValidString(id) || !validDigest(salt) {
		return "", errGroupProof
	}
	return groupDigest(map[string]string{"type": "hsulab.mesh-group-member/1", "machineId": id, "salt": salt})
}

func branchDigest(left, right string) (string, error) {
	return groupDigest(map[string]string{"type": "hsulab.mesh-group-node/1", "left": left, "right": right})
}

// GroupCommitmentFor sorts machine IDs by byte order without mutating g.
// Each round hashes adjacent left/right digests and promotes a lone final
// node unchanged. Empty groups use a separate domain and admit no proofs.
func GroupCommitmentFor(g Group, salts GroupSalts) (GroupCommitment, error) {
	return buildGroupTree(g, salts)
}

// buildGroupTree collects just the requested paths before reducing each
// level in place. It needs no retained tree or per-member proof cache.
func buildGroupTree(g Group, salts GroupSalts, leaves ...*GroupLeafProof) (GroupCommitment, error) {
	var zero GroupCommitment
	if !validPrivateGroup(g) || len(salts.Members) != len(g.Members) || !validDigest(salts.Name) {
		return zero, errGroupProof
	}
	name, err := groupDigest(map[string]string{"type": "hsulab.mesh-group-name/1", "name": g.Name, "salt": salts.Name})
	if err != nil {
		return zero, err
	}
	ids := slices.Clone(g.Members)
	slices.Sort(ids)
	positions := make([]int, len(leaves))
	for i, leaf := range leaves {
		pos, ok := slices.BinarySearch(ids, leaf.MachineID)
		if !ok {
			return zero, errGroupProof
		}
		positions[i], leaf.Salt = pos, salts.Members[leaf.MachineID]
	}
	level := make([]string, len(ids))
	seen := map[string]bool{salts.Name: true}
	for i, id := range ids {
		salt := salts.Members[id]
		if seen[salt] {
			return zero, errGroupProof
		}
		seen[salt] = true
		level[i], err = memberDigest(id, salt)
		if err != nil {
			return zero, err
		}
	}
	if len(level) == 0 {
		empty, err := groupDigest(map[string]string{"type": "hsulab.mesh-group-empty/1"})
		if err != nil {
			return zero, err
		}
		level = []string{empty}
	}
	for len(level) > 1 {
		for i, leaf := range leaves {
			pos := positions[i]
			if sibling := pos ^ 1; sibling < len(level) {
				leaf.Path = append(leaf.Path, GroupStep{Hash: level[sibling], Left: sibling < pos})
			}
			positions[i] /= 2
		}
		for i := 0; i < len(level); i += 2 {
			if i+1 == len(level) {
				level[i/2] = level[i]
				break
			}
			level[i/2], err = branchDigest(level[i], level[i+1])
			if err != nil {
				return zero, err
			}
		}
		level = level[:(len(level)+1)/2]
	}
	return GroupCommitment{
		Type: GroupCommitmentType, GroupID: g.GroupID, Version: g.Version,
		PrevHash: g.PrevHash, NameHash: name, MembersRoot: level[0],
	}, nil
}

func checkGroupEnvelope(c GroupCommitment, g Group, env policy.Envelope) error {
	raw, err := jcs.Marshal(c)
	if err != nil || env.Payload != policy.EncodeBase64URL(raw) || len(env.Signatures) != len(g.Signers) {
		return errGroupProof
	}
	// Signers is metadata outside the commitment. It must exactly identify
	// the signing keys, and must never be used to establish trust.
	seen := make(map[string]bool, len(g.Signers))
	for _, sig := range env.Signatures {
		if seen[sig.KeyID] || !slices.Contains(g.Signers, sig.KeyID) {
			return errGroupProof
		}
		seen[sig.KeyID] = true
	}
	return nil
}

func verifyGroupEnvelope(env policy.Envelope, admins identity.Authority) (Head, error) {
	for _, key := range admins.Keys {
		if key.Session != nil {
			return Head{}, errGroupProof
		}
	}
	for _, sig := range env.Signatures {
		if _, revoked := admins.Revoked[sig.KeyID]; revoked {
			return Head{}, errGroupProof
		}
	}
	c, hash, err := openDurable[GroupCommitment](env, admins)
	if err != nil {
		return Head{}, err
	}
	return Head{Version: c.Version, Hash: hash}, nil
}

// VerifyGroupCommitment checks the full private record, administrator
// signature and predecessor. env.Payload must encode JCS(GroupCommitment).
func VerifyGroupCommitment(g Group, salts GroupSalts, env policy.Envelope, admins identity.Authority, id string, last Head) (VerifiedGroup, error) {
	c, err := GroupCommitmentFor(g, salts)
	if err != nil || c.GroupID != id || !last.next(c.Version, c.PrevHash) || checkGroupEnvelope(c, g, env) != nil {
		return VerifiedGroup{}, errGroupProof
	}
	head, err := verifyGroupEnvelope(env, admins)
	if err != nil {
		return VerifiedGroup{}, err
	}
	g.Members, g.Signers = slices.Clone(g.Members), slices.Clone(g.Signers)
	return VerifiedGroup{doc: g, head: head}, nil
}

// ExtractPairProof projects an already verified record. Projection is not
// authentication. The recipient must verify against independent admin pins.
func ExtractPairProof(g Group, salts GroupSalts, env policy.Envelope, src, dst string) (PairProof, error) {
	if src == dst {
		return PairProof{}, errGroupProof
	}
	p := PairProof{Source: GroupLeafProof{MachineID: src}, Target: GroupLeafProof{MachineID: dst}}
	c, err := buildGroupTree(g, salts, &p.Source, &p.Target)
	if err != nil || checkGroupEnvelope(c, g, env) != nil {
		return PairProof{}, errGroupProof
	}
	p.Commitment, p.Signatures = c, slices.Clone(env.Signatures)
	for i, sig := range p.Signatures {
		switch sig.Type {
		case policy.KeyTypeEd25519:
			p.Signatures[i].AuthenticatorData, p.Signatures[i].ClientDataJSON = "", ""
		case policy.KeyTypeWebAuthn:
		default:
			return PairProof{}, errGroupProof
		}
	}
	return p, nil
}

func (leaf GroupLeafProof) matches(id, root string) bool {
	if leaf.MachineID != id || len(leaf.Path) == 0 || len(leaf.Path) > 63 {
		return false
	}
	hash, err := memberDigest(id, leaf.Salt)
	if err != nil {
		return false
	}
	for _, step := range leaf.Path {
		if !validDigest(step.Hash) {
			return false
		}
		left, right := hash, step.Hash
		if step.Left {
			left, right = right, left
		}
		hash, err = branchDigest(left, right)
		if err != nil {
			return false
		}
	}
	return hash == root
}

// VerifyPairProof checks a current commitment against independently pinned
// administrator keys and returns only the two proven members. The caller must
// establish freshness separately, e.g. with a Portal proof of the latest head.
// No historical membership list is needed, even for newly enrolled peers.
func VerifyPairProof(p PairProof, admins identity.Authority, id, src, dst string) (VerifiedGroup, error) {
	c := p.Commitment
	if c.Type != GroupCommitmentType || c.GroupID != id || !validGroupHeader(id, c.Version, c.PrevHash) ||
		!validDigest(c.NameHash) || !validDigest(c.MembersRoot) || len(admins.Keys) == 0 || len(admins.Chains) != 0 ||
		src == dst || p.Source.Salt == p.Target.Salt || !p.Source.matches(src, c.MembersRoot) || !p.Target.matches(dst, c.MembersRoot) {
		return VerifiedGroup{}, errGroupProof
	}
	raw, err := jcs.Marshal(c)
	if err != nil {
		return VerifiedGroup{}, err
	}
	head, err := verifyGroupEnvelope(policy.Envelope{Payload: policy.EncodeBase64URL(raw), Signatures: p.Signatures}, admins)
	if err != nil {
		return VerifiedGroup{}, err
	}
	return VerifiedGroup{doc: Group{Type: GroupType, GroupID: id, Version: c.Version, PrevHash: c.PrevHash, Members: []string{src, dst}}, head: head}, nil
}
