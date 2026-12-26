package certman

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestRenewal(t *testing.T) {
	now := time.Now()
	readonly := false
	c := config{Domain: "origin.example.test", Mode: "certbot", ObserveOnly: &readonly, SSH: "example.test:22"}
	if !c.validMode() {
		t.Fatal("generic config")
	}
	var got []string
	fail := false
	s := schedule{ask: func(_ context.Context, op string) (proof, error) {
		got = append(got, op)
		if fail && op == "renew" {
			return proof{}, errors.New("interrupt")
		}
		var p proof
		fp := strings.Repeat("a", 64)
		raw := `{"stage":"current","domain":"origin.example.test","verified":true,"disk_fingerprint":"` + fp + `","served":{"fingerprint":"` + fp + `","expires":"` + now.Add(40*24*time.Hour).UTC().Format(time.RFC3339) + `"}}`
		if e := json.Unmarshal([]byte(raw), &p); e != nil {
			t.Fatal(e)
		}
		return p, nil
	}}
	run := func(delta time.Duration, ops, stage string) {
		t.Helper()
		got = nil
		r := s.cycle(context.Background(), c, now.Add(delta))
		if strings.Join(got, ",") != ops || r.Stage != stage || r.Decision != (stage == "critical") {
			t.Fatal(got, r.Stage, r.Decision)
		}
	}
	run(0, "renew,inspect", "current")
	run(time.Hour, "inspect", "current")
	fail = true
	run(12*time.Hour, "renew,inspect", "critical")
	run(12*time.Hour+time.Minute, "inspect", "critical")
	fail = false
	run(13*time.Hour, "renew,inspect", "current")
	readonly = true
	run(26*time.Hour, "inspect", "current")
	p, _ := s.ask(context.Background(), "inspect")
	if p.ok("another.example.test", now) || p.ok(c.Domain, p.Served.Expires) {
		t.Fatal("domain or expiration")
	}
	p.Verified = false
	if p.ok(c.Domain, now) {
		t.Fatal("unverified")
	}
	p.Verified = true
	p.Disk = strings.Repeat("b", 64)
	if p.ok(c.Domain, now) {
		t.Fatal("disk drift")
	}
}
