package certman

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
	"github.com/tongmun/tongmun/go/pkg/tongmun"
)

// 실제 MsgMan 대신 루프백의 독립 mTLS 수신기로 SDK 등록과 접수 확인을 검증한다.
func TestReportSession(t *testing.T) {
	now := time.Now()
	client, ca := fakePair(t, name, now.Add(-time.Hour), now.Add(time.Hour))
	var count atomic.Int32
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/ws" || len(r.TLS.VerifiedChains) == 0 {
			t.Error("mTLS")
			return
		}
		c, e := websocket.Accept(w, r, nil)
		if e != nil {
			t.Error(e)
			return
		}
		defer c.CloseNow()
		ctx := r.Context()
		var in map[string]any
		if wsjson.Read(ctx, c, &in) != nil || in["type"] != "register" {
			t.Error("register")
			return
		}
		count.Add(1)
		if wsjson.Write(ctx, c, map[string]any{"type": "registered", "version": 1, "instance": "certman"}) != nil {
			return
		}
		for {
			var p map[string]any
			if wsjson.Read(ctx, c, &p) != nil {
				return
			}
			if p["topic"] != topic || p["type"] != "publish" {
				t.Error("unexpected frame")
				return
			}
			if wsjson.Write(ctx, c, map[string]any{"type": "accepted", "version": 1, "instance": "certman", "publisher": "certman", "id": p["id"]}) != nil {
				return
			}
		}
	}))
	s.TLS = &tls.Config{ClientCAs: ca, ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS12}
	s.StartTLS()
	defer s.Close()
	t.Setenv("TONGMUN_CLIENT_INSTANCE", "certman")
	t.Setenv("TONGMUN_CLIENT_URL", "wss"+strings.TrimPrefix(s.URL, "https")+"/ws")
	for variable, b := range map[string][]byte{
		"CA":  pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw}),
		"KEY": client.Key, "CERT": client.Cert,
	} {
		file := filepath.Join(t.TempDir(), variable)
		must(t, exclusive(file, b))
		t.Setenv("TONGMUN_CLIENT_"+variable+"_FILE", file)
	}
	var bus reporter
	defer bus.close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for i := 0; i < 2; i++ {
		bus.connect(ctx)
		if !bus.publish(ctx, tongmun.Message{Kind: "report", ID: randomID(), Topic: topic, Subject: name, Payload: []byte("{}"), OccurredAt: now.UTC()}) {
			t.Fatal("publish")
		}
	}
	if count.Load() != 1 {
		t.Fatal("did not reuse connection")
	}
}

func TestDecisionAndBusy(t *testing.T) {
	o, _, fresh := sample(t)
	run := func(rc receipt, e error) exchange {
		return func(context.Context, request) (receipt, error) { return rc, e }
	}
	c := context.Background()
	want, e := o.verify(fresh)
	must(t, e)
	if !reconcile(c, o.verifier, fresh, run(receipt{"current", want}, nil), want.Expires.Add(-time.Hour)).Decision {
		t.Fatal("renewal alert")
	}
	bad := reconcile(c, o.verifier, fresh, run(receipt{}, errCert), time.Now())
	if !bad.Decision || bad.Retry {
		t.Fatal("permanent error")
	}
	busy := reconcile(c, o.verifier, fresh, run(receipt{Stage: "busy"}, nil), time.Now())
	if busy.Decision || !busy.Retry {
		t.Fatal("temporary error")
	}
}
