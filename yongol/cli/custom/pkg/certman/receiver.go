package certman

import (
	"certman/internal/tangdown/cli/services/policy"
	"context"
	"crypto/tls"
	"encoding/json"
	tm "github.com/tangine/tangine/go/pkg/tangine"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// 요청에 경로나 실행 명령은 없다. Pair가 없으면 원본을 대조만 한다.
type request struct {
	Domain string
	Pair   *pair
}
type receipt struct {
	Stage  string   `json:"stage"`
	Served identity `json:"served"`
}
type origin struct {
	verifier
	base    string
	inspect func() (identity, error)
	reload  func() bool
}

func onlyLocal(address string) bool {
	host, port, err := net.SplitHostPort(address)
	ip := net.ParseIP(host)
	if err != nil || port != "443" || !ip.IsPrivate() {
		return false
	}
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		n, ok := a.(*net.IPNet)
		if ok && ip.Equal(n.IP) {
			return true
		}
	}
	return false
}
func (v verifier) probe(address string) (identity, error) {
	c, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", address, &tls.Config{ServerName: v.name, RootCAs: v.roots, MinVersion: tls.VersionTLS12})
	if err != nil {
		return identity{}, errCert
	}
	defer c.Close()
	return certificateID(c.ConnectionState().PeerCertificates[0]), nil
}
func apacheReload() bool {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, a := range [][]string{{"/usr/sbin/httpd", "-t", "-f", "/etc/httpd/conf/jw-origin.conf"}, {"/usr/bin/systemctl", "reload", "jw-origin.service"}} {
		cmd := exec.CommandContext(ctx, a[0], a[1:]...)
		cmd.Env = []string{"PATH=/usr/sbin:/usr/bin"}
		if cmd.Run() != nil {
			return false
		}
	}
	return true
}
func decode(in io.Reader, value any) error {
	data, err := io.ReadAll(io.LimitReader(in, 4*maxPart+1))
	if err != nil || len(data) > 4*maxPart || json.Unmarshal(data, value) != nil {
		return errCert
	}
	return nil
}

func Receive(_ tm.Context, _ tm.Backing) error {
	cfg, err := load()
	if err != nil || !onlyLocal(cfg.LocalTLS) || os.Getenv("SSH_ORIGINAL_COMMAND") != "" {
		return errCert
	}
	v := verifier{name: cfg.Domain}
	o := origin{v, "/etc/gateman/origin", func() (identity, error) { return v.probe(cfg.LocalTLS) }, apacheReload}
	var r request
	ch := make(chan error, 1)
	go func() { ch <- decode(os.Stdin, &r) }()
	select {
	case err := <-ch:
		if err != nil {
			return errCert
		}
	case <-time.After(10 * time.Second):
		return errCert
	}
	if *cfg.ObserveOnly {
		return json.NewEncoder(os.Stdout).Encode(o.observe(r))
	}
	return json.NewEncoder(os.Stdout).Encode(o.process(r))
}

// 초기 인계는 파일 시스템을 전혀 열지 않고 Apache가 보내는 인증서만 읽는다.
func (o origin) observe(r request) receipt {
	if r.Domain != o.name || r.Pair != nil {
		return receipt{Stage: "critical"}
	}
	live, err := o.inspect()
	if err != nil {
		return receipt{Stage: "critical"}
	}
	return receipt{"observed", live}
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
func exclusive(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err = f.Write(data); err != nil {
		return err
	}
	return f.Sync()
}
func (o origin) stage(p pair, id identity) (string, error) {
	target := filepath.Join("releases", id.Fingerprint)
	dir := filepath.Join(o.base, target)
	releases := filepath.Dir(dir)
	if _, err := os.Lstat(dir); os.IsNotExist(err) {
		tmp, err := os.MkdirTemp(releases, ".candidate-")
		if err != nil {
			return "", errCert
		}
		if exclusive(filepath.Join(tmp, "server.crt"), p.Cert) != nil || exclusive(filepath.Join(tmp, "server.key"), p.Key) != nil || syncDir(tmp) != nil || os.Rename(tmp, dir) != nil || syncDir(releases) != nil {
			return "", errCert
		}
	}
	got, err := o.disk(target)
	if err != nil || got != id {
		return "", errCert
	}
	return target, nil
}
func (o origin) disk(target string) (identity, error) {
	if !strings.HasPrefix(target, "releases/") || !filepath.IsLocal(target) || filepath.Clean(target) != target || strings.Count(target, "/") != 1 {
		return identity{}, errCert
	}
	dir := filepath.Join(o.base, target)
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() {
		return identity{}, errCert
	}
	p, err := readPair(dir, "server.crt", "server.key")
	if err != nil {
		return identity{}, err
	}
	return o.verify(p)
}
func (o origin) link(name, target string) error {
	tmp := filepath.Join(o.base, "."+name+"-"+randomID())
	if err := os.Symlink(target, tmp); err != nil {
		return err
	}
	if err := os.Rename(tmp, filepath.Join(o.base, name)); err != nil {
		return err
	}
	return syncDir(o.base)
}
func (o origin) confirm(id identity) bool {
	if !o.reload() {
		return false
	}
	until := time.Now().Add(7 * time.Second)
	for time.Now().Before(until) {
		got, err := o.inspect()
		if err == nil && got == id {
			return true
		}
		time.Sleep(200 * time.Millisecond)
	}
	return false
}
func (o origin) process(r request) receipt {
	if r.Domain != o.name {
		return receipt{Stage: "critical"}
	}
	lock, err := os.Open(o.base)
	if err != nil {
		return receipt{Stage: "critical"}
	}
	defer lock.Close()
	if syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return receipt{Stage: "busy"}
	}
	current, err := os.Readlink(filepath.Join(o.base, "current"))
	if err != nil {
		return receipt{Stage: "critical"}
	}
	current = strings.TrimSuffix(current, "/")
	disk, diskErr := o.disk(current)
	live, liveErr := o.inspect()
	consistent := liveErr == nil && diskErr == nil && disk == live
	if r.Pair == nil {
		if consistent {
			return receipt{"current", live}
		}
		return receipt{"drift", live}
	}
	want, err := o.verify(*r.Pair)
	if err != nil {
		return receipt{"critical", live}
	}
	older := (diskErr == nil && want.Expires.Before(disk.Expires)) || (liveErr == nil && want.Expires.Before(live.Expires))
	f := facts{valid: true, same: consistent && want == live, older: older}
	action := f.disposition()
	if action != "deploy" {
		return receipt{action, live}
	}
	target, err := o.stage(*r.Pair, want)
	if err != nil {
		return receipt{"critical", live}
	}
	// 실패한 지문을 디스크에 남겨 파드 재시작 때에도 같은 세대를 반복 재장전하지 않는다.
	failed := filepath.Join(o.base, target, "failed")
	if _, err := os.Lstat(failed); !os.IsNotExist(err) {
		return receipt{"critical", live}
	}
	// 현재 링크와 서비스가 다르면 중단 전 마지막으로 확인한 정상본을 복구 기준으로 쓴다.
	old := current
	if consistent {
		if o.link("previous", current) != nil {
			return receipt{"critical", live}
		}
	} else {
		old, _ = os.Readlink(filepath.Join(o.base, "previous"))
		safe, e := o.disk(old)
		if liveErr == nil && (e != nil || safe != live) {
			return receipt{"critical", live}
		}
		if liveErr != nil && diskErr == nil && current != target {
			old = current
		}
	}
	if o.link("current", target) == nil && o.confirm(want) {
		return receipt{"applied", want}
	}
	marked := exclusive(failed, []byte("reload or TLS failed\n")) == nil && syncDir(filepath.Dir(failed)) == nil
	previous, e := o.disk(old)
	restore := facts{failed: true, oldValid: e == nil && previous != want}
	if restore.holds(policy.CheckingRestore) && o.link("current", old) == nil && o.confirm(previous) {
		if !marked {
			return receipt{"critical", previous}
		}
		return receipt{"restored", previous}
	}
	now, _ := o.inspect()
	return receipt{"critical", now}
}
