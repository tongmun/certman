package certman

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"certman/internal/tangdown/cli/services/policy"
	"github.com/tongmun/tongmun/go/pkg/tongmun"
	"golang.org/x/crypto/ssh"
)

const name = "service.example.test"

func must(t *testing.T, e error) {
	t.Helper()
	if e != nil {
		t.Fatal(e)
	}
}
func sample(t *testing.T) (origin, pair, pair) {
	t.Helper()
	now := time.Now()
	old, roots := fakePair(t, name, now.Add(-time.Hour), now.Add(10*24*time.Hour))
	fresh, more := fakePair(t, name, now.Add(-time.Hour), now.Add(45*24*time.Hour))
	_ = more
	// 독립 생성된 PKI의 중간 CA를 시험 전용 신뢰 저장소에 추가한다.
	_, tail := pem.Decode(fresh.Cert)
	if !roots.AppendCertsFromPEM(tail) {
		t.Fatal("intermediate")
	}
	base := t.TempDir()
	must(t, os.Mkdir(filepath.Join(base, "releases"), 0700))
	o := origin{base: base, verifier: verifier{name, roots}}
	current, err := o.verify(old)
	must(t, err)
	link, err := o.stage(old, current)
	must(t, err)
	must(t, o.link("current", link))
	o.inspect = func() (identity, error) { return current, nil }
	o.reload = func() bool {
		next, err := os.Readlink(filepath.Join(base, "current"))
		if err != nil {
			return false
		}
		nextID, err := o.disk(next)
		if err != nil {
			return false
		}
		current = nextID
		return true
	}
	return o, old, fresh
}

func TestCertificates(t *testing.T) {
	o, old, fresh := sample(t)
	now := time.Now()
	expired, ep := fakePair(t, name, now.Add(-time.Hour), now.Add(-time.Minute))
	mismatch := o.verifier
	mismatch.name = "other.example.test"
	for _, bad := range []struct {
		v verifier
		p pair
	}{
		{verifier{name, ep}, expired}, {mismatch, fresh}, {o.verifier, pair{old.Cert, fresh.Key}},
		{verifier{name, x509.NewCertPool()}, fresh}, {o.verifier, pair{old.Cert, nil}},
	} {
		if _, err := bad.v.verify(bad.p); err == nil {
			t.Fatal("invalid certificate accepted")
		}
	}
	if o.process(request{"wrong", &fresh}).Stage != "critical" {
		t.Fatal("wrong target")
	}
	if o.process(request{name, &fresh}).Stage != "applied" {
		t.Fatal("upgrade")
	}
	if o.process(request{name, &old}).Stage != "blocked" {
		t.Fatal("downgrade")
	}
}
func TestRestore(t *testing.T) {
	o, old, fresh := sample(t)
	original, e := o.verify(old)
	must(t, e)
	reload := o.reload
	calls := 0
	o.reload = func() bool { calls++; return calls > 1 && reload() }
	got := o.process(request{name, &fresh})
	if got.Stage != "restored" || got.Served != original || calls != 2 {
		t.Fatalf("%+v, calls %d", got, calls)
	}
	if o.process(request{name, &fresh}).Stage != "critical" || calls != 2 {
		t.Fatal("repeated failed reload")
	}
	o, _, fresh = sample(t)
	o.reload = func() bool { return false }
	if o.process(request{name, &fresh}).Stage != "critical" {
		t.Fatal("partial failure")
	}
}
func TestLostResponseAndRestart(t *testing.T) {
	o, _, fresh := sample(t)
	applies := 0
	send := func(ctx context.Context, r request) (receipt, error) {
		rc := o.process(r)
		if r.Pair != nil {
			applies++
			return receipt{}, io.ErrUnexpectedEOF
		}
		return rc, nil
	}
	first := reconcile(context.Background(), o.verifier, fresh, send, time.Now())
	again := reconcile(context.Background(), o.verifier, fresh, send, time.Now())
	if first.Stage != "unreachable" || !first.Retry || again.Stage != "current" || applies != 1 {
		t.Fatalf("%+v %+v %d", first, again, applies)
	}
}
func TestInvalidAndExpiring(t *testing.T) {
	o, _, _ := sample(t)
	if !reconcile(context.Background(), o.verifier, pair{}, nil, time.Now()).Decision {
		t.Fatal("invalid")
	}
	for _, f := range []facts{{critical: true}, {expiring: true}, {older: true}} {
		if !f.holds(policy.CheckingDecide) {
			t.Fatal("decision", f)
		}
	}
}

func sshLoop(t *testing.T, o origin) (c config) {
	t.Helper()
	c.Domain = name
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	encoded, err := ssh.MarshalPrivateKey(key, "synthetic")
	must(t, err)
	c.KeyFile = filepath.Join(t.TempDir(), "id")
	must(t, exclusive(c.KeyFile, pem.EncodeToMemory(encoded)))
	client, err := ssh.NewPublicKey(pub)
	must(t, err)
	_, hostkey, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	host, err := ssh.NewSignerFromKey(hostkey)
	must(t, err)
	c.HostKey = ssh.FingerprintSHA256(host.PublicKey())
	conf := ssh.ServerConfig{PublicKeyCallback: func(m ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
		if m.User() != "certman" || !bytes.Equal(k.Marshal(), client.Marshal()) {
			return nil, errors.New("wrong client")
		}
		return nil, nil
	}}
	conf.AddHostKey(host)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	must(t, err)
	c.SSH = l.Addr().String()
	done := make(chan bool)
	go func() {
		defer close(done)
		for {
			sock, err := l.Accept()
			if err != nil {
				return
			}
			func() {
				defer sock.Close()
				sock.SetDeadline(time.Now().Add(10 * time.Second))
				conn, chs, reqs, err := ssh.NewServerConn(sock, &conf)
				if err != nil {
					return
				}
				defer conn.Close()
				go ssh.DiscardRequests(reqs)
				in, ok := <-chs
				if !ok || in.ChannelType() != "session" {
					return
				}
				ch, requests, err := in.Accept()
				if err != nil {
					return
				}
				defer ch.Close()
				req, ok := <-requests
				if !ok || req.Type != "shell" {
					return
				}
				req.Reply(true, nil)
				var q request
				if decode(ch, &q) != nil {
					return
				}
				json.NewEncoder(ch).Encode(o.process(q))
				ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
			}()
		}
	}()
	t.Cleanup(func() { l.Close(); <-done })
	return c
}
func TestProjectedSSH(t *testing.T) {
	o, old, fresh := sample(t)
	checkRotation(t, o, old, fresh)
}
func checkRotation(t *testing.T, o origin, old, fresh pair) {
	t.Helper()
	reload := o.reload
	var calls atomic.Int32
	o.reload = func() bool { calls.Add(1); return reload() }
	c := sshLoop(t, o)
	c.Mount = t.TempDir()
	next := func(p pair) {
		generation := randomID()
		d := filepath.Join(c.Mount, generation)
		must(t, os.Mkdir(d, 0700))
		must(t, exclusive(filepath.Join(d, "tls.crt"), p.Cert))
		must(t, exclusive(filepath.Join(d, "tls.key"), p.Key))
		must(t, os.Symlink(generation, filepath.Join(c.Mount, "stage")))
		must(t, os.Rename(filepath.Join(c.Mount, "stage"), filepath.Join(c.Mount, "..data")))
	}
	ctx := context.Background()
	wrong := c
	wrong.HostKey = "SHA256:wrong"
	if _, err := wrong.exchange(ctx, request{Domain: name}); err == nil {
		t.Fatal("pin")
	}
	received := []string{}
	w := watcher{v: o.verifier, send: c.exchange, report: func(_ context.Context, m tongmun.Message) bool {
		var r report
		must(t, json.Unmarshal(m.Payload, &r))
		if bytes.Contains(m.Payload, []byte("PRIVATE KEY")) || m.Topic != topic || r.Decision {
			t.Fatalf("bad receipt %v", r.Stage)
		}
		received = append(received, r.Stage)
		return true
	}}
	tick := func(now time.Time) { p, e := c.mounted(); must(t, e); w.tick(ctx, p, now) }
	start := time.Now()
	next(old)
	tick(start)
	next(fresh)
	tick(start.Add(time.Second))
	tick(start.Add(2 * time.Second))
	tick(start.Add(7 * time.Minute))
	w.last = [32]byte{}
	tick(start.Add(8 * time.Minute))
	if fmt.Sprint(received) != "[current applied current]" || calls.Load() != 1 {
		t.Fatalf("events %v reloads %d", received, calls.Load())
	}
}

// 실제 Apache 프로세스와 새 TLS 소켓을 사용한다. OS 서비스나 기존 인증서는 사용하지 않는다.
func TestApacheLoopback(t *testing.T) {
	if _, err := os.Stat("/usr/sbin/apache2"); err != nil {
		t.Skip("Debian Apache unavailable")
	}
	o, old, fresh := sample(t)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	must(t, err)
	addr := l.Addr().String()
	l.Close()
	conf := filepath.Join(o.base, "test.conf")
	cfg := fmt.Sprintf(`ServerRoot "%s"
DefaultRuntimeDir "%s"
PidFile "%s/pid"
ErrorLog "%s/error.log"
LoadModule mpm_event_module /usr/lib/apache2/modules/mod_mpm_event.so
LoadModule authz_core_module /usr/lib/apache2/modules/mod_authz_core.so
LoadModule socache_shmcb_module /usr/lib/apache2/modules/mod_socache_shmcb.so
LoadModule ssl_module /usr/lib/apache2/modules/mod_ssl.so
Listen %s
ServerName %s
SSLEngine on
SSLCertificateFile "%s/current/server.crt"
SSLCertificateKeyFile "%s/current/server.key"
<Location />
  Require all denied
</Location>
`, o.base, o.base, o.base, o.base, addr, name, o.base, o.base)
	must(t, exclusive(conf, []byte(cfg)))
	cmd := exec.Command("/usr/sbin/apache2", "-f", conf, "-DFOREGROUND")
	cmd.Stderr = os.Stderr
	must(t, cmd.Start())
	t.Cleanup(func() { cmd.Process.Signal(syscall.SIGTERM); cmd.Wait() })
	o.inspect = func() (identity, error) { return o.probe(addr) }
	o.reload = func() bool {
		return exec.Command("/usr/sbin/apache2", "-t", "-f", conf).Run() == nil && cmd.Process.Signal(syscall.SIGUSR1) == nil
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		if _, e := o.inspect(); e == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("test apache not ready")
		}
		time.Sleep(30 * time.Millisecond)
	}
	checkRotation(t, o, old, fresh)
}
