// Command tunnelcert makes the keys of the WebSocket tunnel's inner TLS (PROTOCOL.md 8.1a).
//
//	go run ./tools/tunnelcert ca   -out DIR                      # once: the pinned CA (keep ca.key offline)
//	go run ./tools/tunnelcert leaf -ca DIR -out DIR [-days 730]  # the relay's inner certificate, signed by the CA
//
// The CA certificate is embedded in pkg/transport (tunnel_ca.pem) and pinned by every client; the system roots are
// never used for the inner handshake. The leaf goes into the relay's tunnel secret. Private keys are written with
// mode 0600 and never printed.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"time"
)

// relayHost is the inner server name; the client verifies the inner certificate for it.
const relayHost = "relay.hsulab.net"

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: tunnelcert ca -out DIR | tunnelcert leaf -ca DIR -out DIR [-days N]")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "ca":
		fs := flag.NewFlagSet("ca", flag.ExitOnError)
		out := fs.String("out", "", "output directory")
		_ = fs.Parse(os.Args[2:])
		err = makeCA(*out)
	case "leaf":
		fs := flag.NewFlagSet("leaf", flag.ExitOnError)
		caDir := fs.String("ca", "", "directory with ca.crt and ca.key")
		out := fs.String("out", "", "output directory")
		days := fs.Int("days", 730, "validity in days")
		_ = fs.Parse(os.Args[2:])
		err = makeLeaf(*caDir, *out, *days)
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "tunnelcert:", err)
		os.Exit(1)
	}
}

func serial() (*big.Int, error) {
	return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
}

func makeCA(out string) error {
	if out == "" {
		return errors.New("-out is required")
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	sn, err := serial()
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          sn,
		Subject:               pkix.Name{Organization: []string{"HsuLab"}, CommonName: "HsuLab Connect relay tunnel CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(20, 0, 0),
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		// The CA only ever signs the relay's tunnel certificate.
		PermittedDNSDomainsCritical: true,
		PermittedDNSDomains:         []string{relayHost},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		return err
	}
	if err := write(out, "ca.crt", "CERTIFICATE", der, 0o644); err != nil {
		return err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return err
	}
	if err := write(out, "ca.key", "PRIVATE KEY", keyDER, 0o600); err != nil {
		return err
	}
	sum := sha256.Sum256(der)
	fmt.Println("ca.crt sha256:", hex.EncodeToString(sum[:]))
	return nil
}

func makeLeaf(caDir, out string, days int) error {
	if caDir == "" || out == "" || days <= 0 {
		return errors.New("-ca, -out and a positive -days are required")
	}
	ca, caKey, err := loadCA(caDir)
	if err != nil {
		return err
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	sn, err := serial()
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: sn,
		Subject:      pkix.Name{Organization: []string{"HsuLab"}, CommonName: relayHost},
		DNSNames:     []string{relayHost},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.AddDate(0, 0, days),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, pub, caKey)
	if err != nil {
		return err
	}
	if err := write(out, "tls.crt", "CERTIFICATE", der, 0o644); err != nil {
		return err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return err
	}
	if err := write(out, "tls.key", "PRIVATE KEY", keyDER, 0o600); err != nil {
		return err
	}
	fmt.Println("tls.crt valid until", tmpl.NotAfter.Format(time.DateOnly))
	return nil
}

func loadCA(dir string) (*x509.Certificate, ed25519.PrivateKey, error) {
	certPEM, err := os.ReadFile(filepath.Join(dir, "ca.crt")) //nolint:gosec // G304: the CA directory is the operator's argument
	if err != nil {
		return nil, nil, err
	}
	b, _ := pem.Decode(certPEM)
	if b == nil {
		return nil, nil, errors.New("ca.crt is not PEM")
	}
	cert, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		return nil, nil, err
	}
	keyPEM, err := os.ReadFile(filepath.Join(dir, "ca.key")) //nolint:gosec // G304: the CA directory is the operator's argument
	if err != nil {
		return nil, nil, err
	}
	k, _ := pem.Decode(keyPEM)
	if k == nil {
		return nil, nil, errors.New("ca.key is not PEM")
	}
	key, err := x509.ParsePKCS8PrivateKey(k.Bytes)
	if err != nil {
		return nil, nil, err
	}
	priv, ok := key.(ed25519.PrivateKey)
	if !ok {
		return nil, nil, errors.New("ca.key is not Ed25519")
	}
	return cert, priv, nil
}

func write(dir, name, typ string, der []byte, mode os.FileMode) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, name), pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), mode)
}
