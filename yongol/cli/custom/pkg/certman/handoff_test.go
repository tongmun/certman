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
