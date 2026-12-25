package certman

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"
)

// fakePair builds a synthetic root -> intermediate -> leaf chain in memory.
// The leaf is valid for the DNS name in [from, until]; both CAs outlive it by
// a day on each side, so only the leaf's validity decides expiry outcomes.
// The returned pool contains only the root.
func fakePair(t *testing.T, name string, from, until time.Time) (pair, *x509.CertPool) {
	t.Helper()

	newKey := func() *ecdsa.PrivateKey {
		t.Helper()
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("generate key: %v", err)
		}
		return key
	}

	// issue signs tmpl with signer; a nil parent means self-signed.
	issue := func(tmpl, parent *x509.Certificate, key, signer *ecdsa.PrivateKey) *x509.Certificate {
		t.Helper()
		serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
		if err != nil {
			t.Fatalf("generate serial: %v", err)
		}
		tmpl.SerialNumber = serial.Add(serial, big.NewInt(1))
		if parent == nil {
			parent = tmpl
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, signer)
		if err != nil {
			t.Fatalf("create certificate %q: %v", tmpl.Subject.CommonName, err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatalf("parse certificate %q: %v", tmpl.Subject.CommonName, err)
		}
		return cert
	}

	caFrom, caUntil := from.Add(-24*time.Hour), until.Add(24*time.Hour)

	rootKey := newKey()
	root := issue(&x509.Certificate{
		Subject:               pkix.Name{CommonName: "certman synthetic test root"},
		NotBefore:             caFrom,
		NotAfter:              caUntil,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}, nil, rootKey, rootKey)

	interKey := newKey()
	inter := issue(&x509.Certificate{
		Subject:               pkix.Name{CommonName: "certman synthetic test intermediate"},
		NotBefore:             caFrom,
		NotAfter:              caUntil,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}, root, interKey, rootKey)

	leafKey := newKey()
	leaf := issue(&x509.Certificate{
		Subject:               pkix.Name{CommonName: "certman synthetic test leaf"},
		DNSNames:              []string{name},
		NotBefore:             from,
		NotAfter:              until,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}, inter, leafKey, interKey)

	keyDER, err := x509.MarshalPKCS8PrivateKey(leafKey)
	if err != nil {
		t.Fatalf("marshal leaf key: %v", err)
	}

	chain := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw})
	chain = append(chain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: inter.Raw})...)

	roots := x509.NewCertPool()
	roots.AddCert(root)

	return pair{
		Cert: chain,
		Key:  pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
	}, roots
}
