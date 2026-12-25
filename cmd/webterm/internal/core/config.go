// Package core is the browser web terminal (PROTOCOL.md 12.8) without the browser: config checks, host-key
// pinning, the relay open sequence, the SSH session and the end-reason mapping. The WebAssembly entry point
// (cmd/webterm) supplies a WebSocket and WebCrypto callbacks; tests supply Go ones.
package core

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// DefaultTerm is the TERM of the remote pty when the config names none.
const DefaultTerm = "xterm-256color"

// Default and maximum terminal size in cells.
const (
	DefaultCols = 80
	DefaultRows = 24
	maxCells    = 4096
)

// Config is what the page passes to open(), field for field (strings as JS gives them).
type Config struct {
	RelayURL      string
	UserID        string
	MachineID     string
	GrantID       string
	TerminalKeyID string
	// Proof is the JSON of the requester proof {links, delegation?, terminal}; terminal is required here.
	Proof string
	// TargetNoiseKey is the machine's X25519 Noise static key, base64url.
	TargetNoiseKey string
	// MachinePublicKey (base64url Ed25519), GenesisKeyID and HostKeys (the hsulab.host-keys/1 envelope JSON)
	// pin the SSH host keys.
	MachinePublicKey string
	GenesisKeyID     string
	HostKeys         string
	// Genesis is the JSON of the machine's enrollment approval bundle (genesis + MACHINE link, PROTOCOL.md
	// 12.1a), as Connect returns it. TrustAnchors are sha256: passkey key IDs that Portal lists for the owner;
	// one genesis signer chain must be rooted in one of them. RPID is the WebAuthn relying party ID the page is
	// served from (location.hostname); the origin is https://RPID. Together they anchor the machine key before
	// anything is connected (verifyGenesis).
	Genesis      string
	TrustAnchors []string
	RPID         string
	// MemberKeys are Portal's member keys (memberKeys of GET /connect-bridge/stream-keys). They verify the links by
	// which Portal added a Passkey to the owner's chain (PROTOCOL.md 12.36). Without them such a chain is refused.
	MemberKeys []JWK
	SSHUser    string
	// SSHCertificate is the OpenSSH authorized_keys line of the user certificate; SSHPublicKey the raw
	// Ed25519 key it certifies, base64url.
	SSHCertificate string
	SSHPublicKey   string
	// NoisePublicKey is the browser's X25519 Noise static key, base64url.
	NoisePublicKey string
	Cols, Rows     int
	Term           string
}

// JWK is one RFC 7517 Ed25519 public key as Portal lists it: kid is the sha256: key ID of the raw key in x.
type JWK struct {
	KTY, CRV, X, KID string
}

// params is a checked Config.
type params struct {
	relayURL      string
	userID        string
	machineID     string
	grantID       string
	terminalKeyID string
	terminalKey   ed25519.PublicKey
	proof         policy.RequesterProof
	targetNoise   []byte
	noisePublic   []byte
	machineKey    ed25519.PublicKey
	genesisKeyID  string
	genesis       []byte
	trustAnchors  []string
	rpID          string
	memberKeys    map[string]ed25519.PublicKey
	hostKeysDoc   []byte
	sshUser       string
	sshCert       *ssh.Certificate
	sshKey        ed25519.PublicKey
	cols, rows    int
	term          string
}

var (
	uuidRE  = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	tokenRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	// userRE is a POSIX-ish login name (the sshLogin accounts Portal lists).
	userRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9._-]{0,63}$`)
	termRE = regexp.MustCompile(`^[A-Za-z0-9._+-]{1,64}$`)
	// keyIDRE is a sha256: key ID (policy.KeyIDFor).
	keyIDRE = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	// rpIDRE is a lowercase DNS hostname (labels of 1 to 63 characters), as location.hostname gives it.
	rpIDRE = regexp.MustCompile(`^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
)

// MaxTrustAnchors and MaxMemberKeys bound the lists a config may carry; maxRPIDLength is the longest DNS name.
const (
	MaxTrustAnchors = 256
	MaxMemberKeys   = 256
	maxRPIDLength   = 253
)

// CheckTrustAnchors checks that there are at most MaxTrustAnchors entries and each is a sha256: key ID.
func CheckTrustAnchors(anchors []string) error {
	if len(anchors) > MaxTrustAnchors {
		return fmt.Errorf("trustAnchors has more than %d entries", MaxTrustAnchors)
	}
	for _, a := range anchors {
		if !keyIDRE.MatchString(a) {
			return errors.New("trustAnchors entries are sha256: key IDs")
		}
	}
	return nil
}

// CheckRPID checks that s is a lowercase DNS hostname of at most 253 characters (letters, digits, hyphens and
// dots), the WebAuthn relying party ID of the page.
func CheckRPID(s string) error {
	if len(s) > maxRPIDLength || !rpIDRE.MatchString(s) {
		return errors.New("rpId is not a lowercase DNS hostname")
	}
	return nil
}

// parseMemberKeys checks that every entry is an Ed25519 key named by its own key ID.
func parseMemberKeys(list []JWK) (map[string]ed25519.PublicKey, error) {
	if len(list) > MaxMemberKeys {
		return nil, fmt.Errorf("memberKeys has more than %d entries", MaxMemberKeys)
	}
	keys := make(map[string]ed25519.PublicKey, len(list))
	for _, k := range list {
		public, err := decodeKey32(k.X, "memberKeys x")
		if err != nil {
			return nil, err
		}
		if k.KTY != "OKP" || k.CRV != "Ed25519" || k.KID != policy.KeyIDFor(public) {
			return nil, errors.New("memberKeys entries are Ed25519 JWKs whose kid is their key ID")
		}
		keys[k.KID] = public
	}
	return keys, nil
}

// parse checks every field and decodes the keys. It does not verify signatures: the genesis is verified by
// VerifyGenesis, the host-keys document by VerifyHostKeys, the proof by the target.
func (c Config) parse() (params, error) {
	p := params{
		userID: c.UserID, machineID: c.MachineID, grantID: c.GrantID, terminalKeyID: c.TerminalKeyID,
		genesisKeyID: c.GenesisKeyID, genesis: []byte(c.Genesis), hostKeysDoc: []byte(c.HostKeys), sshUser: c.SSHUser,
		cols: c.Cols, rows: c.Rows, term: c.Term,
	}
	var err error
	if p.relayURL, err = checkRelayURL(c.RelayURL); err != nil {
		return params{}, err
	}
	if !uuidRE.MatchString(c.UserID) || !uuidRE.MatchString(c.MachineID) {
		return params{}, errors.New("userId and machineId must be UUIDs")
	}
	if !tokenRE.MatchString(c.GrantID) {
		return params{}, errors.New("grantId is invalid")
	}
	if !strings.HasPrefix(c.TerminalKeyID, "sha256:") || !strings.HasPrefix(c.GenesisKeyID, "sha256:") {
		return params{}, errors.New("terminalKeyId and genesisKeyId are sha256: key IDs")
	}
	if err := CheckTrustAnchors(c.TrustAnchors); err != nil {
		return params{}, err
	}
	p.trustAnchors = c.TrustAnchors
	if err := CheckRPID(c.RPID); err != nil {
		return params{}, err
	}
	p.rpID = c.RPID
	if p.memberKeys, err = parseMemberKeys(c.MemberKeys); err != nil {
		return params{}, err
	}
	if !userRE.MatchString(c.SSHUser) {
		return params{}, errors.New("sshUser is invalid")
	}
	if p.targetNoise, err = decodeKey32(c.TargetNoiseKey, "targetNoiseKey"); err != nil {
		return params{}, err
	}
	if p.noisePublic, err = decodeKey32(c.NoisePublicKey, "noisePublicKey"); err != nil {
		return params{}, err
	}
	if p.machineKey, err = decodeKey32(c.MachinePublicKey, "machinePublicKey"); err != nil {
		return params{}, err
	}
	if p.sshKey, err = decodeKey32(c.SSHPublicKey, "sshPublicKey"); err != nil {
		return params{}, err
	}
	if p.sshCert, err = parseUserCert(c.SSHCertificate, p.sshKey); err != nil {
		return params{}, err
	}
	if p.proof, p.terminalKey, err = c.parseProof(p.noisePublic); err != nil {
		return params{}, err
	}
	if p.cols == 0 && p.rows == 0 {
		p.cols, p.rows = DefaultCols, DefaultRows
	}
	if !validSize(p.cols, p.rows) {
		return params{}, errors.New("cols and rows must be 1..4096")
	}
	if p.term == "" {
		p.term = DefaultTerm
	}
	if !termRE.MatchString(p.term) {
		return params{}, errors.New("term is invalid")
	}
	return p, nil
}

// checkRelayURL allows wss:// anywhere and ws:// only to the local machine (development).
func checkRelayURL(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" {
		return "", errors.New("relayURL is not a WebSocket URL")
	}
	switch u.Scheme {
	case "wss":
	case "ws":
		host := u.Hostname()
		if ip := net.ParseIP(host); host != "localhost" && (ip == nil || !ip.IsLoopback()) {
			return "", errors.New("relayURL may use ws:// only for localhost")
		}
	default:
		return "", errors.New("relayURL must be wss://")
	}
	return u.String(), nil
}

// decodeKey32 decodes a raw 32-byte key (X25519 or Ed25519 public key).
func decodeKey32(s, name string) ([]byte, error) {
	b, err := policy.DecodeBase64URL(s)
	if err != nil || len(b) != keySize {
		return nil, fmt.Errorf("%s must be %d bytes of base64url", name, keySize)
	}
	return b, nil
}

// keySize is the length of a raw X25519 or Ed25519 public key.
const keySize = 32

// parseUserCert parses the authorized_keys line of a user certificate for key.
func parseUserCert(line string, key ed25519.PublicKey) (*ssh.Certificate, error) {
	pub, _, _, rest, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("sshCertificate is not one OpenSSH certificate line")
	}
	cert, ok := pub.(*ssh.Certificate)
	if !ok || cert.CertType != ssh.UserCert {
		return nil, errors.New("sshCertificate is not a user certificate")
	}
	want, err := ssh.NewPublicKey(key)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(cert.Key.Marshal(), want.Marshal()) {
		return nil, errors.New("sshCertificate does not certify sshPublicKey")
	}
	return cert, nil
}

// parseProof parses the proof and checks that its terminal key is the one this config names: its key
// ID, user, machine and Noise key. It returns the terminal key's Ed25519 public key.
func (c Config) parseProof(noisePublic []byte) (policy.RequesterProof, ed25519.PublicKey, error) {
	proof, err := policy.ParseRequesterProof([]byte(c.Proof))
	if err != nil {
		return policy.RequesterProof{}, nil, fmt.Errorf("proof: %w", err)
	}
	if proof.Terminal == nil {
		return policy.RequesterProof{}, nil, errors.New("proof has no terminal key")
	}
	raw, err := policy.DecodeBase64URL(proof.Terminal.Payload)
	if err != nil {
		return policy.RequesterProof{}, nil, errors.New("proof terminal payload is not base64url")
	}
	doc, key, noiseKey, err := policy.ParseTerminalKey(raw)
	if err != nil {
		return policy.RequesterProof{}, nil, fmt.Errorf("proof terminal: %w", err)
	}
	switch {
	case doc.KeyID != c.TerminalKeyID:
		return policy.RequesterProof{}, nil, errors.New("proof terminal key is not terminalKeyId")
	case doc.UserID != c.UserID || doc.MachineID != c.MachineID:
		return policy.RequesterProof{}, nil, errors.New("proof terminal key is for another user or machine")
	case !bytes.Equal(noiseKey, noisePublic):
		return policy.RequesterProof{}, nil, errors.New("proof terminal noiseKey is not noisePublicKey")
	}
	return proof, ed25519.PublicKey(key.Public), nil
}

func validSize(cols, rows int) bool {
	return cols >= 1 && rows >= 1 && cols <= maxCells && rows <= maxCells
}
