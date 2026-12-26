package certman

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"golang.org/x/crypto/ssh"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"certman/internal/tangdown/cli/services/policy"
	tm "github.com/tangine/tangine/go/pkg/tangine"
	"github.com/tongmun/tongmun/go/pkg/tongmun"
)

func randomID() string { return strings.ToLower(rand.Text()) }

type config struct {
	Mode        string `json:"mode"`
	ObserveOnly *bool  `json:"observe_only"`
	Domain      string `json:"domain"`
	Mount       string `json:"mount"`
	SSH         string `json:"ssh"`
	HostKey     string `json:"host_key"`
	KeyFile     string `json:"key_file"`
	LocalTLS    string `json:"local_tls"`
}

func load() (config, error) {
	var c config
	b, err := readFile(os.Getenv("CERTMAN_CONFIG"))
	if err != nil || json.Unmarshal(b, &c) != nil || c.ObserveOnly == nil || c.Domain == "" || strings.ContainsAny(c.Domain, "* /:\n") {
		return c, errCert
	}
	return c, nil
}

// Kubelet 폴더 마운트의 ..data를 한 번만 따라가 같은 세대에서 읽는다.
func (c config) mounted() (pair, error) {
	base, err := filepath.EvalSymlinks(c.Mount)
	if err != nil {
		return pair{}, errCert
	}
	dir, err := filepath.EvalSymlinks(filepath.Join(c.Mount, "..data"))
	if err != nil || filepath.Dir(dir) != base {
		return pair{}, errCert
	}
	return readPair(dir, "tls.crt", "tls.key")
}

type exchange func(context.Context, request) (receipt, error)

func (c config) exchange(ctx context.Context, req request) (receipt, error) {
	var response receipt
	err := c.roundTrip(ctx, req, &response, 65*time.Second)
	return response, err
}
func (c config) roundTrip(ctx context.Context, req, outValue any, limit time.Duration) error {
	key, err := readFile(c.KeyFile)
	if err != nil {
		return errCert
	}
	signer, err := ssh.ParsePrivateKey(key)
	if err != nil || !strings.HasPrefix(c.HostKey, "SHA256:") {
		return errCert
	}
	settings := &ssh.ClientConfig{User: "certman", Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: func(_ string, _ net.Addr, k ssh.PublicKey) error {
			if ssh.FingerprintSHA256(k) != c.HostKey {
				return errCert
			}
			return nil
		}}
	if c.Mode == "certbot" {
		settings.HostKeyAlgorithms = []string{ssh.KeyAlgoED25519}
	}
	conn, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", c.SSH)
	if err != nil {
		return err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	if conn.SetDeadline(time.Now().Add(limit)) != nil {
		return errCert
	}
	remote, channels, requests, err := ssh.NewClientConn(conn, c.SSH, settings)
	if err != nil {
		return errCert
	}
	client := ssh.NewClient(remote, channels, requests)
	defer client.Close()
	s, err := client.NewSession()
	if err != nil {
		return errCert
	}
	defer s.Close()
	data, err := json.Marshal(req)
	if err != nil {
		return errCert
	}
	s.Stdin = bytes.NewReader(data)
	out, err := s.StdoutPipe()
	if err != nil || s.Shell() != nil {
		return errCert
	}
	if decode(io.LimitReader(out, 2048), outValue) != nil || s.Wait() != nil {
		return io.ErrUnexpectedEOF
	}
	return nil
}

type report struct {
	Domain  string   `json:"domain"`
	Desired identity `json:"desired"`
	receipt
	Decision bool `json:"decision_required"`
	Retry    bool `json:"retry"`
}

func transportStage(err error) string {
	if errors.Is(err, errCert) {
		return "critical"
	}
	return "unreachable"
}

func reconcile(ctx context.Context, v verifier, p pair, send exchange, now time.Time) (r report) {
	r.Domain = v.name
	var err error
	r.Desired, err = v.verify(p)
	defer func() {
		f := facts{expiring: !r.Desired.Expires.IsZero() && r.Desired.Expires.Sub(now) < 7*24*time.Hour,
			critical:  r.Stage == "critical" || r.Stage == "invalid" || r.Stage == "restored",
			older:     r.Stage == "blocked",
			retryable: r.Stage == "busy" || r.Stage == "unreachable"}
		r.Decision = f.holds(policy.CheckingDecide)
		r.Retry = f.holds(policy.CheckingRetry)
	}()
	if err != nil {
		r.Stage = "invalid"
		return
	}
	q := request{Domain: v.name}
	r.receipt, err = send(ctx, q)
	if err != nil {
		r.Stage = transportStage(err)
		return
	}
	switch r.Stage {
	case "busy", "critical", "blocked":
		return
	case "current", "drift":
	default:
		r.Stage = "critical"
		return
	}
	f := facts{valid: true, same: r.Stage == "current" && r.Served == r.Desired, older: r.Desired.Expires.Before(r.Served.Expires)}
	r.Stage = f.disposition()
	if r.Stage != "deploy" {
		return
	}
	q.Pair = &p
	r.receipt, err = send(ctx, q)
	if err != nil {
		r.Stage = transportStage(err)
		return
	}
	switch r.Stage {
	case "current", "applied":
		if r.Served != r.Desired {
			r.Stage = "critical"
		}
	case "busy", "blocked", "critical", "restored":
	default:
		r.Stage = "critical"
	}
	return
}

const topic = "certman.status"

type reporter struct{ client *tongmun.Client }

func (s *reporter) close() {
	if s.client != nil {
		s.client.Close()
		s.client = nil
	}
}

// 구독이 없는 발행자도 접속을 유지한다. 재접속 시 미확인 보고는 같은 ID로 전송한다.
func (s *reporter) connect(ctx context.Context) {
	if s.client != nil {
		wait, cancel := context.WithTimeout(ctx, time.Millisecond)
		_, err := s.client.Receive(wait)
		cancel()
		if errors.Is(err, context.DeadlineExceeded) {
			return
		}
		s.close()
	}
	url := os.Getenv("TONGMUN_CLIENT_URL")
	ca, err := readFile(os.Getenv("TONGMUN_CLIENT_CA_FILE"))
	roots := x509.NewCertPool()
	if err != nil || !strings.HasPrefix(url, "wss://") || !roots.AppendCertsFromPEM(ca) {
		return
	}
	cert, err := tls.LoadX509KeyPair(os.Getenv("TONGMUN_CLIENT_CERT_FILE"), os.Getenv("TONGMUN_CLIENT_KEY_FILE"))
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	client, err := tongmun.Connect(ctx, tongmun.Config{
		URL: url, Instance: os.Getenv("TONGMUN_CLIENT_INSTANCE"), Publish: []string{topic}, RootCAs: roots, ClientCertificate: &cert})
	if err == nil {
		s.client = client
	}
}

func (s *reporter) publish(ctx context.Context, m tongmun.Message) bool {
	if s.client == nil {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if s.client.Publish(ctx, m) != nil {
		s.close()
		return false
	}
	return true
}

type watcher struct {
	v      verifier
	send   exchange
	report func(context.Context, tongmun.Message) bool
	last   [32]byte
	next   time.Time
	queued []tongmun.Message
	prev   report
}

type status struct {
	report
	Checked time.Time
}

var latest atomic.Pointer[status]

func (w *watcher) collect(ctx context.Context, r report, now time.Time) {
	latest.Store(&status{r, now.UTC()})
	if r != w.prev {
		b, _ := json.Marshal(r)
		msg := tongmun.Message{ID: randomID(), Kind: "report", Topic: topic, Subject: w.v.name, Payload: b, OccurredAt: now.UTC()}
		if len(w.queued) >= 128 {
			w.queued = w.queued[1:]
		}
		w.queued = append(w.queued, msg)
		w.prev = r
		os.Stderr.WriteString("certman: " + r.Stage + "\n")
	}
	w.next = now.Add(5 * time.Minute)
	if r.Retry {
		w.next = now.Add(time.Minute)
	}
}
func (w *watcher) flush(ctx context.Context) {
	if len(w.queued) > 0 && w.report(ctx, w.queued[0]) {
		w.queued = w.queued[1:]
	}
}
func (w *watcher) inspect(ctx context.Context, expected string, now time.Time) {
	defer w.flush(ctx)
	digest := sha256.Sum256([]byte(expected))
	if w.last == digest && now.Before(w.next) {
		return
	}
	w.last = digest
	r := report{Domain: w.v.name}
	b, err := hex.DecodeString(expected)
	if err != nil || len(b) != sha256.Size || strings.ToLower(expected) != expected {
		r.Stage = "invalid"
	} else {
		r.Desired.Fingerprint = expected
		r.receipt, err = w.send(ctx, request{Domain: w.v.name})
		switch {
		case err != nil:
			r.Stage = transportStage(err)
		case r.Stage != "observed" || r.Served.Fingerprint != expected || !r.Served.Expires.After(now):
			r.Stage = "critical"
		default:
			r.Desired = r.Served
		}
	}
	f := facts{critical: r.Stage == "invalid" || r.Stage == "critical", retryable: r.Stage == "unreachable",
		expiring: !r.Served.Expires.IsZero() && r.Served.Expires.Sub(now) < 30*24*time.Hour}
	r.Decision = f.holds(policy.CheckingDecide)
	r.Retry = f.holds(policy.CheckingRetry)
	w.collect(ctx, r, now)
}

func (w *watcher) tick(ctx context.Context, p pair, now time.Time) {
	hash := sha256.New()
	hash.Write(p.Cert)
	hash.Write(p.Key)
	digest := [32]byte(hash.Sum(nil))
	if digest != w.last || !now.Before(w.next) {
		r := reconcile(ctx, w.v, p, w.send, now)
		w.collect(ctx, r, now)
		w.last = digest
	}
	w.flush(ctx)
}

type runtime struct {
	cancel      context.CancelFunc
	done        chan struct{}
	observeOnly bool
}

var active atomic.Pointer[runtime]

func Open(c tm.Context, _ tm.Backing) error {
	cfg, err := load()
	if err != nil || !filepath.IsAbs(cfg.KeyFile) || (cfg.Mode != "certbot" && !filepath.IsAbs(cfg.Mount)) || !cfg.validMode() || cfg.HostKey == "" || cfg.SSH == "" {
		return errCert
	}
	ctx, cancel := context.WithCancel(tm.GoContext(c))
	s := &runtime{cancel, make(chan struct{}), *cfg.ObserveOnly}
	if !active.CompareAndSwap(nil, s) {
		cancel()
		return errCert
	}
	latest.Store(nil)
	go func() { defer close(s.done); cfg.loop(ctx) }()
	return nil
}
func Close(_ tm.Context, _ tm.Backing) error {
	if s := active.Swap(nil); s != nil {
		s.cancel()
		<-s.done
	}
	return nil
}
func (cfg config) loop(ctx context.Context) {
	if cfg.Mode == "certbot" {
		cfg.runCertbot(ctx)
		return
	}
	var err error
	var bus reporter
	defer bus.close()
	w := watcher{v: verifier{name: cfg.Domain}, send: cfg.exchange, report: bus.publish}
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	missing := 0
	for {
		bus.connect(ctx)
		var p pair
		if *cfg.ObserveOnly {
			p.Cert, err = readFile(filepath.Join(cfg.Mount, "fingerprint"))
		} else {
			p, err = cfg.mounted()
		}
		if err != nil {
			missing++
			p = pair{}
		} else {
			missing = 0
		}
		if missing == 0 || missing >= 3 {
			if *cfg.ObserveOnly {
				w.inspect(ctx, strings.TrimSpace(string(p.Cert)), time.Now())
			} else {
				w.tick(ctx, p, time.Now())
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
