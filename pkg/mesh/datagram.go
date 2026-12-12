package mesh

import (
	"encoding/binary"
	"errors"
	"io"
)

// WriteDatagram frames one WireGuard message on a dedicated, already authenticated
// peer stream. One writer owns each direction. Any I/O failure retires the stream.
func WriteDatagram(w io.Writer, ciphertext []byte) error {
	size := len(ciphertext)
	if size < 1 || size > 65535 {
		return errors.New("invalid datagram size")
	}
	var hdr [2]byte
	binary.BigEndian.PutUint16(hdr[:], uint16(size))
	if err := writeFull(w, hdr[:]); err != nil {
		return err
	}
	return writeFull(w, ciphertext)
}

func writeFull(w io.Writer, data []byte) error {
	n, err := w.Write(data)
	if err == nil && n != len(data) {
		return io.ErrShortWrite
	}
	return err
}

// ReadDatagram reads into a reusable caller-owned buffer. An invalid length or
// truncated frame is fatal, so no subsequent bytes can be mistaken for a header.
func ReadDatagram(r io.Reader, buf []byte) ([]byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(hdr[:]))
	if n == 0 || n > len(buf) {
		return nil, errors.New("invalid datagram size")
	}
	if _, err := io.ReadFull(r, buf[:n]); err != nil {
		return nil, err
	}
	return buf[:n], nil
}
