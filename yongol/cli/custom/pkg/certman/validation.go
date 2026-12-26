package certman

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io"
	"os"
	"path/filepath"
	"time"

	"certman/internal/tangdown/cli/services/policy"
	tm "github.com/tangine/tangine/go/pkg/tangine"
)

var Funcs = tm.Registry{
	"Open": {Fn: Open}, "Close": {Fn: Close}, "Receive": {Fn: Receive},
	"ReadPage":   {Fn: ReadPage, Usage: "in: {request: object}\nout: {content: string, policy: string}\n"},
	"CommandSet": {Fn: CommandSet, Usage: "in: {email: string, trace: string}\nout: {service: string, commands: any}\n"},
	"ReadStatus": {Fn: ReadStatus, Usage: "in: {email: string, trace: string}\nout: {domain: string, stage: string, fingerprint: string, expires: string, checked: string, decision: bool, observe-only: bool}\n"},
}
var errCert = errors.New("certman: 인증서 또는 설정 검증 실패")

const maxPart = 128 << 10

type pair struct{ Cert, Key []byte }
type identity struct {
	Fingerprint string    `json:"fingerprint"`
	Expires     time.Time `json:"expires"`
}
type verifier struct {
	name  string
	roots *x509.CertPool
}

func readFile(path string) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, errCert
	}
	defer file.Close()
	b, err := io.ReadAll(io.LimitReader(file, maxPart+1))
	if err != nil || len(b) == 0 || len(b) > maxPart {
		return nil, errCert
	}
	return b, nil
}

func readPair(dir, cert, key string) (pair, error) {
	crt, err := readFile(filepath.Join(dir, cert))
	if err != nil {
		return pair{}, err
	}
	pk, err := readFile(filepath.Join(dir, key))
	return pair{crt, pk}, err
}

func certificateID(leaf *x509.Certificate) identity {
	hash := sha256.Sum256(leaf.Raw)
	return identity{hex.EncodeToString(hash[:]), leaf.NotAfter.UTC()}
}

func (v verifier) verify(p pair) (identity, error) {
	if len(p.Cert) > maxPart || len(p.Key) > maxPart {
		return identity{}, errCert
	}
	pk, tail := pem.Decode(p.Key)
	if pk == nil || len(bytes.TrimSpace(tail)) != 0 || !bytes.HasPrefix(bytes.TrimSpace(p.Key), []byte("-----BEGIN ")) {
		return identity{}, errCert
	}
	for rest := bytes.TrimSpace(p.Cert); len(rest) > 0; {
		if !bytes.HasPrefix(rest, []byte("-----BEGIN CERTIFICATE-----")) {
			return identity{}, errCert
		}
		block, next := pem.Decode(rest)
		if block == nil || block.Type != "CERTIFICATE" {
			return identity{}, errCert
		}
		rest = bytes.TrimSpace(next)
	}
	chain, err := tls.X509KeyPair(p.Cert, p.Key)
	if err != nil {
		return identity{}, errCert
	}
	leaf, err := x509.ParseCertificate(chain.Certificate[0])
	if err != nil || leaf.IsCA || v.name == "" {
		return identity{}, errCert
	}
	pool := x509.NewCertPool()
	prev := leaf
	for _, raw := range chain.Certificate[1:] {
		parent, err := x509.ParseCertificate(raw)
		if err != nil || prev.CheckSignatureFrom(parent) != nil {
			return identity{}, errCert
		}
		pool.AddCert(parent)
		prev = parent
	}
	if _, err = leaf.Verify(x509.VerifyOptions{DNSName: v.name, Roots: v.roots, Intermediates: pool}); err != nil {
		return identity{}, errCert
	}
	return certificateID(leaf), nil
}

type facts struct{ valid, same, oldValid, older, failed, expiring, critical, retryable, due, observe bool }
type verdict = func(tm.Context, tm.Backing) (float64, any)

func (f facts) holds(check verdict) bool {
	c := tm.NewContext()
	c.Set("rotation", map[string]any{"due": f.due, "observe": f.observe, "valid": f.valid, "same": f.same, "oldValid": f.oldValid, "older": f.older,
		"failed": f.failed, "expiring": f.expiring, "critical": f.critical, "retryable": f.retryable})
	score, detail := check(c, nil)
	_, failed := detail.(error)
	return !failed && score > 0
}
func (f facts) disposition() string {
	switch {
	case f.holds(policy.CheckingKeep):
		return "current"
	case f.holds(policy.CheckingDeploy):
		return "deploy"
	default:
		return "blocked"
	}
}
