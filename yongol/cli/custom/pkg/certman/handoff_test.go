package certman

import (
	"context"
	"github.com/gin-gonic/gin"
	tm "github.com/tangine/tangine/go/pkg/tangine"
	"github.com/tongmun/tongmun/go/pkg/tongmun"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestObserveOnly(t *testing.T) {
	now := time.Now()
	o, old, _ := sample(t)
	current, err := o.verify(old)
	must(t, err)
	o.base = "/not-an-origin"
	o.reload = func() bool { t.Fatal("reload in observation mode"); return false }
	if o.observe(request{name, &old}).Stage != "critical" {
		t.Fatal("accepted a deployment")
	}
	n := 0
	w := watcher{
		v: o.verifier,
		send: func(_ context.Context, q request) (receipt, error) {
			if q.Pair != nil {
				t.Fatal("sent a key")
			}
			n++
			return o.observe(q), nil
		},
		report: func(context.Context, tongmun.Message) bool { return true },
	}
	w.inspect(context.Background(), current.Fingerprint, now)
	if w.prev.Stage != "observed" || w.prev.Served != current || !w.prev.Decision {
		t.Fatal("10 day warning")
	}
	w.inspect(context.Background(), current.Fingerprint, now.Add(time.Minute))
	if n != 1 {
		t.Fatal("duplicate monitor")
	}
	w.inspect(context.Background(), strings.Repeat("a", 64), now.Add(time.Minute))
	if w.prev.Stage != "critical" || !w.prev.Decision {
		t.Fatal("did not reject drift")
	}
	w.inspect(context.Background(), "", now.Add(2*time.Minute))
	if w.prev.Stage != "invalid" || n != 2 {
		t.Fatal("invalid fingerprint")
	}
}

func TestPageStates(t *testing.T) {
	t.Cleanup(func() { latest.Store(nil); active.Store(nil) })
	now := time.Now()
	id := identity{strings.Repeat("a", 64), now.Add(time.Hour)}
	const (
		attempt = "<dt>마지막 확인 시도 (UTC)</dt>"
		unseen  = "<dt>최근 관측 시각 (UTC)</dt><dd>미관측</dd>"
		off     = "자동 교체는 꺼져"
		replace = "실제 서비스 인증서를 대조합니다"
	)
	seen := func(at time.Time) string { return "<dt>최근 관측 시각 (UTC)</dt><dd>" + stamp(at) + "</dd>" }
	for _, tc := range []struct {
		name         string
		observeOnly  bool
		status       *status
		want, absent []string
	}{
		{"pending", false, nil,
			[]string{"<h2>첫 확인을 기다리고 있습니다</h2>", unseen, "<dt>만료 시각 (UTC)</dt><dd>미관측</dd>", "<dt>SHA-256 지문</dt><dd>미관측</dd>"},
			[]string{"<dt>원본</dt>", attempt, off, replace}},
		{"observed", true, &status{report{Domain: name, receipt: receipt{"observed", id}}, now},
			[]string{"<h2>원본 지문 일치</h2>", "<dd>" + name + "</dd>", seen(now), stamp(id.Expires), id.Fingerprint, off},
			[]string{"미관측", attempt, replace}},
		{"unreachable", false, &status{report{Domain: name, receipt: receipt{Stage: "unreachable"}}, now},
			[]string{"<h2>연결 재시도</h2>", unseen, attempt + "<dd>" + stamp(now) + "</dd>", replace},
			[]string{off}},
		{"stale", true, &status{report{Domain: name, receipt: receipt{"observed", id}}, now.Add(-9 * time.Minute)},
			[]string{`<h2 class="tm-error">확인 지연</h2>`, seen(now.Add(-9 * time.Minute))},
			[]string{"미관측", attempt}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			active.Store(&runtime{observeOnly: tc.observeOnly})
			latest.Store(tc.status)
			var out strings.Builder
			must(t, page.Execute(&out, snapshot()))
			body := out.String()
			for _, s := range append(tc.want, "<title>CertMan · 통문</title>", "<h1>CertMan</h1>", "<small>읽기 전용</small>", "원본 서버가 제공하는 인증서") {
				if !strings.Contains(body, s) {
					t.Errorf("missing %q", s)
				}
			}
			for _, s := range tc.absent {
				if strings.Contains(body, s) {
					t.Errorf("unexpected %q", s)
				}
			}
		})
	}
}

func TestPageAndCommand(t *testing.T) {
	t.Cleanup(func() { latest.Store(nil); active.Store(nil) })
	active.Store(&runtime{observeOnly: true})
	now := time.Now()
	id := identity{strings.Repeat("a", 64), now.Add(time.Hour)}
	latest.Store(&status{report{Domain: name, receipt: receipt{"observed", id}}, now})
	gc, _ := gin.CreateTestContext(httptest.NewRecorder())
	gc.Request = httptest.NewRequest("GET", "/certman/", nil)
	c := struct {
		context.Context
		*tm.MapContext
	}{context.WithValue(context.Background(), gin.ContextKey, gc), tm.NewContext()}
	b := tm.Backing{tm.OutSpec{Name: "content", Path: []string{"content"}}, tm.OutSpec{Name: "policy", Path: []string{"policy"}}}
	if ReadPage(c, b) == nil {
		t.Fatal("anonymous page")
	}
	const email = "ops@example.test"
	gc.Request.Header.Set("X-Tongmun-Email", email)
	must(t, ReadPage(c, b))
	html, _ := c.Get("content")
	body := html.(string)
	if !strings.Contains(body, id.Fingerprint) || !strings.Contains(body, "자동 교체는 꺼져") || strings.Contains(body, "TONGMUN_") || strings.Contains(body, email) {
		t.Fatal("view")
	}
	trace := strings.Repeat("b", 32)
	gc.Request = httptest.NewRequest("GET", "/api/certman/commands/status", nil)
	gc.Request.Header.Set("X-Tongmun-Email", email)
	gc.Request.Header.Set("X-Tongmun-Trace-Id", trace)
	b = tm.Backing{tm.InSpec{Name: "email", Value: email}, tm.InSpec{Name: "trace", Value: trace}}
	for _, k := range []string{"domain", "fingerprint", "stage", "expires", "checked", "decision", "observe-only"} {
		b = append(b, tm.OutSpec{Name: k, Path: []string{k}})
	}
	must(t, ReadStatus(c, b))
	if mode, _ := c.Get("observe-only"); mode != true {
		t.Fatal("observe-only")
	}
	gc.Request.Header.Add("X-Tongmun-Email", email)
	if ReadStatus(c, b) == nil {
		t.Fatal("duplicate identity")
	}
}
