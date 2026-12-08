// Package clientstream is the client side of a HsuLab Connect data stream: the length-prefixed StreamHeader
// and requester proof, the Noise prologue, the relay's browser hello (PROTOCOL.md 12.8), and the open
// sequence that ends in an encrypted Noise stream to the target machine. It is shared byte for byte by the
// hsulab CLI and daemon, by the browser terminal (compiled to WebAssembly) and, for the reading and
// verifying halves, by the relay and the target. It runs over any io.ReadWriteCloser and does no dialing.
package clientstream

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"

	"google.golang.org/protobuf/proto"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
)

// MaxHeader bounds a StreamHeader. Headers carry a service name, IDs and a grant ID.
const MaxHeader = 16 << 10

// MaxProof bounds a requester proof frame.
const MaxProof = policy.MaxRequesterProof

// SSHPort is the port of an SSH stream header (the target's sshd on loopback).
const SSHPort = 22

// WriteHeader writes the StreamHeader that opens a data stream: uint32 big-endian length, then the protobuf
// bytes. The header is sent in the clear; the Noise prologue binds it (see Prologue).
func WriteHeader(w io.Writer, h *controlv1.StreamHeader) error {
	data, err := proto.Marshal(h)
	if err != nil {
		return err
	}
	return writeFrame(w, data, MaxHeader, "stream header")
}

// ReadHeader reads one StreamHeader.
func ReadHeader(r io.Reader) (*controlv1.StreamHeader, error) {
	buf, err := readFrame(r, MaxHeader, "stream header")
	if err != nil {
		return nil, err
	}
	h := &controlv1.StreamHeader{}
	if err := proto.Unmarshal(buf, h); err != nil {
		return nil, fmt.Errorf("decode stream header: %w", err)
	}
	return h, nil
}

// Prologue is the byte string both ends bind into the Noise handshake. It is the canonical encoding of the
// header without target_machine_id: the relay strips that field before the target sees the header, and the
// relay overwrites requester from the authenticated session (for a browser, from the terminal key).
// Deterministic marshaling makes both ends produce the same bytes from the same fields.
func Prologue(h *controlv1.StreamHeader) ([]byte, error) {
	c := proto.Clone(h).(*controlv1.StreamHeader) //nolint:forcetypeassert // Clone of a StreamHeader is a StreamHeader
	c.TargetMachineId = ""
	return proto.MarshalOptions{Deterministic: true}.Marshal(c)
}

// NewSSHHeader is the header of a KIND_SSH stream from requester (userID, deviceKeyID) to machineID under
// grantID ("owner" for the owner's own machines).
func NewSSHHeader(userID, deviceKeyID, machineID, grantID string) *controlv1.StreamHeader {
	return &controlv1.StreamHeader{
		Kind:            controlv1.StreamHeader_KIND_SSH,
		Port:            SSHPort,
		Requester:       &controlv1.Requester{UserId: userID, DeviceKeyId: deviceKeyID},
		GrantId:         grantID,
		TargetMachineId: machineID,
	}
}

// WriteProof writes a v1 requester proof (device-link envelopes from the chain root to the device) right
// after the header, before the Noise handshake: uint32 big-endian length, then JSON. The proof is public
// signed material. The target does not trust it by itself: it requires the proof's device noiseKey to equal
// the static key that the handshake authenticates.
func WriteProof(w io.Writer, links []policy.Envelope) error {
	data, err := json.Marshal(links)
	if err != nil {
		return err
	}
	return writeFrame(w, data, MaxProof, "chain proof")
}

// ReadProof reads one v1 proof written by WriteProof. Unknown JSON fields are refused. It is the v1 reader
// as hsulab-cli has it; ReadRequesterProof reads both versions and is stricter.
func ReadProof(r io.Reader) ([]policy.Envelope, error) {
	buf, err := readFrame(r, MaxProof, "chain proof")
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(buf))
	dec.DisallowUnknownFields()
	var links []policy.Envelope
	if err := dec.Decode(&links); err != nil {
		return nil, fmt.Errorf("decode chain proof: %w", err)
	}
	return links, nil
}

// WriteRequesterProof writes p in the frame WriteProof uses: the v1 array when only Links is set (the same
// bytes as WriteProof), the v2 object otherwise.
func WriteRequesterProof(w io.Writer, p policy.RequesterProof) error {
	data, err := policy.MarshalRequesterProof(p)
	if err != nil {
		return err
	}
	return writeFrame(w, data, MaxProof, "requester proof")
}

// ReadRequesterProof reads a v1 or v2 requester proof (policy.ParseRequesterProof).
func ReadRequesterProof(r io.Reader) (policy.RequesterProof, error) {
	buf, err := readFrame(r, MaxProof, "requester proof")
	if err != nil {
		return policy.RequesterProof{}, err
	}
	return policy.ParseRequesterProof(buf)
}

// writeFrame writes uint32 big-endian len(data), then data, in one Write.
func writeFrame(w io.Writer, data []byte, limit int, what string) error {
	if len(data) > limit {
		return fmt.Errorf("%s of %d bytes exceeds %d", what, len(data), limit)
	}
	buf := make([]byte, 4+len(data))
	binary.BigEndian.PutUint32(buf, uint32(len(data))) //nolint:gosec // bounded by limit above
	copy(buf[4:], data)
	_, err := w.Write(buf)
	return err
}

// readFrame reads one frame written by writeFrame, refusing a length over limit before reading it.
func readFrame(r io.Reader, limit int, what string) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := int64(binary.BigEndian.Uint32(hdr[:]))
	if n > int64(limit) {
		return nil, fmt.Errorf("%s of %d bytes exceeds %d", what, n, limit)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}
