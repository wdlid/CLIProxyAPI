package executor

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	sdkAuth "github.com/router-for-me/CLIProxyAPI/v8/sdk/auth"
	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	sdktranslator "github.com/router-for-me/CLIProxyAPI/v8/sdk/translator"
	"github.com/tidwall/gjson"
)

type workforceRoundTripFunc func(*http.Request) (*http.Response, error)

func (f workforceRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestAntigravityWorkforceRefreshAndBAICGeneration(t *testing.T) {
	const model = "gemini-3.8-flash-high"
	calls := 0
	requestCtx, cancelPreparing := context.WithCancel(t.Context())
	defer cancelPreparing()
	transport := workforceRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		body := `{"candidates":[{"content":{"role":"model","parts":[{"text":"ok"}]}}]}`
		switch r.URL.String() {
		case "https://sts.googleapis.com/v1/oauthtoken":
			id, secret, _ := r.BasicAuth()
			if err := r.ParseForm(); err != nil || id != "workforce-client" || secret != "workforce-secret" || r.Form.Get("refresh_token") != "old-workforce-refresh" {
				t.Fatal("unexpected workforce refresh credentials")
			}
			body = `{"access_token":"new-workforce-access","refresh_token":"new-workforce-refresh","expires_in":3600}`
			cancelPreparing()
		case "https://businessaicode.us.rep.googleapis.com/v1beta/projects/license-project/locations/us:generateContent",
			"https://businessaicode.us.rep.googleapis.com/v1beta/projects/license-project/locations/us:streamGenerateContent?alt=sse":
			if r.Header.Get("Authorization") != "Bearer new-workforce-access" || r.Header.Get("X-Goog-User-Project") != "quota-project" {
				t.Fatal("upstream request used wrong workforce token or quota project")
			}
			payload, err := io.ReadAll(r.Body)
			if err != nil {
				t.Fatal(err)
			}
			if gjson.GetBytes(payload, "entitlement.userTier").String() != "gcp-ge-standard-tier" ||
				gjson.GetBytes(payload, "aicode.experience").String() != "rule-model" || gjson.GetBytes(payload, "model").Exists() {
				t.Fatalf("unexpected BAIC payload: %s", payload)
			}
			if r.URL.RawQuery != "" {
				body = "data: " + body + "\n\n"
			}
		default:
			t.Fatalf("unexpected upstream request: %s", r.URL)
		}
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	ctx := context.WithValue(t.Context(), "cliproxy.roundtripper", transport)
	e := NewAntigravityExecutor(&config.Config{Payload: config.PayloadConfig{
		Override: []config.PayloadRule{{
			Models: []config.PayloadModelRule{{Name: model, Protocol: "gemini"}},
			Params: map[string]any{"aicode.experience": "rule-model"},
		}},
	}})
	auth := &cliproxyauth.Auth{
		ID: "antigravity-workforce-test.json", Provider: "antigravity", FileName: "antigravity-workforce-test.json",
		Metadata: map[string]any{
			"type": "antigravity", "auth_method": "workforce", "project_id": "license-project",
			"region": "us", "user_tier": "gcp-ge-standard-tier", "quota_project_id": "quota-project",
			"access_token": "old-workforce-access", "refresh_token": "old-workforce-refresh", "expired": time.Now().Add(-time.Minute).Format(time.RFC3339),
			"client_id": "workforce-client", "client_secret": "workforce-secret",
		},
	}
	store := sdkAuth.NewFileTokenStore()
	store.SetBaseDir(t.TempDir())
	manager := cliproxyauth.NewManager(store, nil, nil)
	registered, err := manager.Register(ctx, auth)
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := manager.PrepareRequestAuth(context.WithValue(requestCtx, "cliproxy.roundtripper", transport), e, registered)
	if err != nil {
		t.Fatal(err)
	}
	records, err := store.List(ctx)
	if err != nil || len(records) != 1 || records[0].Metadata["refresh_token"] != "new-workforce-refresh" {
		t.Fatalf("rotated refresh token was not persisted, records=%d error=%v", len(records), err)
	}
	req := cliproxyexecutor.Request{Model: model, Payload: []byte(`{"contents":[{"role":"user","parts":[{"text":"hi"}]}]}`)}
	opts := cliproxyexecutor.Options{SourceFormat: sdktranslator.FormatGemini}
	response, err := e.Execute(ctx, prepared, req, opts)
	if err != nil || !strings.Contains(string(response.Payload), `"ok"`) {
		t.Fatalf("generation response = %s, err = %v", response.Payload, err)
	}
	stream, err := e.ExecuteStream(ctx, prepared, req, opts)
	if err != nil {
		t.Fatal(err)
	}
	var streamed strings.Builder
	for chunk := range stream.Chunks {
		if chunk.Err != nil {
			t.Fatal(chunk.Err)
		}
		streamed.Write(chunk.Payload)
	}
	if !strings.Contains(streamed.String(), `"ok"`) || calls != 3 {
		t.Fatalf("streaming response = %s, upstream calls = %d", streamed.String(), calls)
	}
	malformed := prepared.Clone()
	delete(malformed.Metadata, "user_tier")
	if _, err := e.Execute(ctx, malformed, req, opts); err == nil || calls != 3 {
		t.Fatalf("malformed credential reached upstream: err=%v, calls=%d", err, calls)
	}
}
