package certman

import (
	"certman/internal/tangdown/cli/services/policy"
	"context"
	"encoding/hex"
	"net"
	"regexp"
	"time"
)

var dnsName = regexp.MustCompile("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?([.][a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$")

func (c config) validMode() bool {
	if c.Mode == "" {
		return true
	}
	host, port, e := net.SplitHostPort(c.SSH)
	return c.Mode == "certbot" && len(c.Domain) <= 253 && dnsName.MatchString(c.Domain) && net.ParseIP(c.Domain) == nil && e == nil && host != "" && port == "22"
}

type proof struct {
	receipt
	Domain   string `json:"domain"`
	Disk     string `json:"disk_fingerprint"`
	Verified bool   `json:"verified"`
}

func (p proof) ok(name string, now time.Time) bool {
	b, e := hex.DecodeString(p.Disk)
	return e == nil && len(b) == 32 && hex.EncodeToString(b) == p.Disk && p.Domain == name && p.Verified && p.Stage == "current" && p.Served.Fingerprint == p.Disk && p.Served.Expires.After(now)
}
func (c config) ask(ctx context.Context, op string) (proof, error) {
	var p proof
	limit := 30 * time.Second
	if op == "renew" {
		limit = 300 * time.Second
	}
	err := c.roundTrip(ctx, struct {
		request
		Operation string `json:"operation"`
	}{request{Domain: c.Domain}, op}, &p, limit)
	return p, err
}

type schedule struct {
	renewFailed bool
	nextRenew   time.Time
	ask         func(context.Context, string) (proof, error)
}

func (s *schedule) cycle(ctx context.Context, c config, now time.Time) report {
	r := report{Domain: c.Domain}
	renew := facts{due: !now.Before(s.nextRenew), observe: *c.ObserveOnly}
	failed := s.renewFailed
	if renew.holds(policy.CheckingRenew) {
		p, err := s.ask(ctx, "renew")
		failed = err != nil || !p.ok(c.Domain, now)
		s.renewFailed = failed
		s.nextRenew = now.Add(12 * time.Hour)
		if failed {
			s.nextRenew = now.Add(time.Hour)
		}
	}
	// 응답을 잃었거나 갱신이 불필요한 경우에도 별도 세션의 TLS 관측을 받는다.
	p, err := s.ask(ctx, "inspect")
	r.Stage = "critical"
	if err != nil {
		r.Stage = transportStage(err)
	} else if p.ok(c.Domain, now) {
		r.Desired = p.Served
		r.Served = p.Served
		if !failed {
			r.Stage = "current"
		}
	}
	f := facts{critical: r.Stage == "critical", retryable: r.Stage == "unreachable", expiring: r.Stage == "current" && r.Served.Expires.Sub(now) < 7*24*time.Hour}
	r.Decision = f.holds(policy.CheckingDecide)
	r.Retry = f.holds(policy.CheckingRetry)
	return r
}

// TCP 준비 신호는 업무 포트와 분리한다. 작업이 지연되어도 오래된 결과로 열어 두지 않는다.
func readiness(ctx context.Context) {
	var l net.Listener
	stop := func() {
		if l != nil {
			l.Close()
			l = nil
		}
	}
	defer stop()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			s := latest.Load()
			if s == nil || s.Stage != "current" || now.Sub(s.Checked) > 8*time.Minute || !s.Served.Expires.After(now) {
				stop()
				continue
			}
			if l != nil {
				continue
			}
			conn, e := net.Listen("tcp", ":8081")
			if e != nil {
				continue
			}
			l = conn
			go func() {
				for {
					c, e := conn.Accept()
					if e != nil {
						return
					}
					c.Close()
				}
			}()
		}
	}
}

func (c config) runCertbot(ctx context.Context) {
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	go readiness(ctx)
	var bus reporter
	defer bus.close()
	w := watcher{v: verifier{name: c.Domain}, report: bus.publish}
	s := schedule{ask: c.ask}
	timer := time.NewTicker(10 * time.Second)
	defer timer.Stop()
	for ctx.Err() == nil {
		if now := time.Now(); !now.Before(w.next) {
			w.collect(ctx, s.cycle(ctx, c, now), time.Now())
		}
		bus.connect(ctx)
		w.flush(ctx)
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
	}
}
