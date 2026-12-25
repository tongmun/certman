package certman

import (
	"crypto/sha256"
	"encoding/base64"
	"html/template"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	tm "github.com/tangine/tangine/go/pkg/tangine"
	service "github.com/tangine/tangstd/go/pkg/errors"
	"github.com/tongmun/tongmun/go/pkg/ui"
)

var traceID = regexp.MustCompile("^[a-f0-9]{32}$")

func admit(c tm.Context, b tm.Backing, cmd bool) error {
	gc, _ := tm.GoContext(c).Value(gin.ContextKey).(*gin.Context)
	denied := service.New(403, "forbidden", "통문 승인 요청만 허용합니다")
	if gc == nil {
		return denied
	}
	gc.Header("Cache-Control", "no-store")
	r := gc.Request
	emails := r.Header.Values("X-Tongmun-Email")
	if r.Method != http.MethodGet || r.ContentLength != 0 || r.URL.RawQuery != "" || len(emails) != 1 || emails[0] == "" || strings.ContainsAny(emails[0], " ,\t\r\n") {
		return denied
	}
	if !cmd {
		return nil
	}
	email, e := tm.Arg[string](c, b, "email")
	trace, t := tm.Arg[string](c, b, "trace")
	if e != nil || t != nil || email != emails[0] || !traceID.MatchString(trace) || !slices.Equal(r.Header.Values("X-Tongmun-Trace-Id"), []string{trace}) {
		return denied
	}
	return nil
}
func CommandSet(c tm.Context, b tm.Backing) error {
	if e := admit(c, b, true); e != nil {
		return e
	}
	if e := b.Set(c, "service", "certman"); e != nil {
		return e
	}
	return b.Set(c, "commands", []map[string]any{{"operationId": "ReadStatus", "path": "/api/certman/commands/status", "parameters": []string{}, "output": map[string]string{"domain": "string", "stage": "string", "fingerprint": "string", "expires": "string", "checked": "string", "decision": "boolean", "observe_only": "boolean"}}})
}

type display struct {
	Domain, Stage, Label, Fingerprint, Expires, Checked string
	Decision, ObserveOnly                               bool
}

func stamp(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}
func snapshot() display {
	r := latest.Load()
	s := active.Load()
	if r == nil || s == nil {
		return display{Stage: "pending", Label: "첫 확인을 기다리고 있습니다", ObserveOnly: true}
	}
	labels := map[string]string{"observed": "원본 지문 일치", "current": "최신 인증서", "applied": "교체 확인", "blocked": "이전 만료일로 후퇴", "invalid": "입력 확인 필요", "critical": "운영자 확인 필요", "unreachable": "연결 재시도", "restored": "이전 정상본 복원", "busy": "다른 작업 진행 중"}
	d := display{r.Domain, r.Stage, labels[r.Stage], r.Served.Fingerprint, stamp(r.Served.Expires), stamp(r.Checked), r.Decision, s.observeOnly}
	if time.Since(r.Checked) > 8*time.Minute {
		d.Stage = "stale"
		d.Label = "확인 지연"
		d.Decision = true
	}
	return d
}
func ReadStatus(c tm.Context, b tm.Backing) error {
	if e := admit(c, b, true); e != nil {
		return e
	}
	d := snapshot()
	for k, v := range map[string]any{"domain": d.Domain, "stage": d.Stage, "fingerprint": d.Fingerprint, "expires": d.Expires, "checked": d.Checked, "decision": d.Decision, "observe-only": d.ObserveOnly} {
		if e := b.Set(c, k, v); e != nil {
			return e
		}
	}
	return nil
}

var page = template.Must(template.New("certman").Parse(ui.Render(`<!doctype html>
<html lang="ko"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>CertMan · 통문</title>
<link rel="icon" href="data:image/png;base64,{{TONGMUN_FAVICON}}">
<style>/*TONGMUN_UI*/.cert{overflow-wrap:anywhere}.cert dd{margin:0 0 1em}.cert code{font-size:.9em}</style></head>
<body><main class="shell"><header class="top">{{TONGMUN_HOME}}<small>읽기 전용</small></header>
<section class="tm-heading"><h1>CertMan</h1><a class="button" href="/certman/">새로고침</a></section>
<p class="tm-muted">원본 서버가 제공하는 인증서의 지문과 만료 시각을 확인합니다.{{if ne .Stage "pending"}} {{if .ObserveOnly}}자동 교체는 꺼져 있습니다.{{else}}지정된 TLS Secret이 갱신되면 원본 인증서를 교체합니다.{{end}}{{end}}</p>
<article class="tm-list cert"><h2{{if .Decision}} class="tm-error"{{end}}>{{.Label}}</h2>
<dl>{{if .Domain}}<dt>원본</dt><dd>{{.Domain}}</dd>{{end}}<dt>최근 관측 시각 (UTC)</dt><dd>{{if .Fingerprint}}{{.Checked}}{{else}}미관측{{end}}</dd>
{{if and .Checked (not .Fingerprint)}}<dt>마지막 확인 시도 (UTC)</dt><dd>{{.Checked}}</dd>{{end}}<dt>만료 시각 (UTC)</dt><dd>{{or .Expires "미관측"}}</dd>
<dt>SHA-256 지문</dt><dd>{{if .Fingerprint}}<code>{{.Fingerprint}}</code>{{else}}미관측{{end}}</dd></dl></article>
</main></body></html>`)))

func ReadPage(c tm.Context, b tm.Backing) error {
	if e := admit(c, b, false); e != nil {
		return e
	}
	var out strings.Builder
	if e := page.Execute(&out, snapshot()); e != nil {
		return errCert
	}
	html := out.String()
	_, tail, _ := strings.Cut(html, "<style>")
	css, _, _ := strings.Cut(tail, "</style>")
	hash := sha256.Sum256([]byte(css))
	if e := b.Set(c, "content", html); e != nil {
		return e
	}
	return b.Set(c, "policy", "default-src 'none'; style-src 'sha256-"+base64.StdEncoding.EncodeToString(hash[:])+"'; img-src data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
}
