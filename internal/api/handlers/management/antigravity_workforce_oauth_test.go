package management

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/antigravity"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func TestStartAntigravityWorkforceLogin_ReauthExistingCredential(t *testing.T) {
	gin.SetMode(gin.TestMode)
	const (
		workforceProvider = "locations/global/workforcePools/corp-pool/providers/okta"
		licenseProject    = "license-proj"
		quotaProject      = "quota-proj"
		fileName          = "custom-wif-slot.json"
		state             = "wif-reauth-state-123"
	)

	authDir := t.TempDir()
	filePath := filepath.Join(authDir, fileName)
	initial := map[string]any{
		"type":               "antigravity",
		"auth_method":        antigravity.WorkforceAuthMethod,
		"workforce_provider": workforceProvider,
		"project_id":         licenseProject,
		"quota_project_id":   quotaProject,
		"region":             "us",
		"user_tier":          "gcp-ge-standard-tier",
		"client_id":          "old-client",
		"client_secret":      "old-secret",
		"access_token":       "old-access",
		"refresh_token":      "old-refresh",
		"expired":            time.Now().Add(-time.Hour).Format(time.RFC3339),
		"prefix":             "team-a",
		"note":               "keep my note",
		"weight":             float64(7),
	}
	rawInitial, err := json.Marshal(initial)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filePath, rawInitial, 0o600); err != nil {
		t.Fatal(err)
	}

	manager := coreauth.NewManager(nil, nil, nil)
	if _, err := manager.Register(t.Context(), &coreauth.Auth{
		ID:          fileName,
		FileName:    fileName,
		Provider:    "antigravity",
		Status:      coreauth.StatusError,
		Unavailable: true,
		Attributes:  map[string]string{coreauth.AttributePath: filePath},
		Metadata:    initial,
	}); err != nil {
		t.Fatal(err)
	}

	h := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: authDir}, manager)
	persistedCh := make(chan *coreauth.Auth, 1)
	h.SetPostAuthPersistHook(func(_ context.Context, auth *coreauth.Auth) error {
		persistedCh <- auth.Clone()
		return nil
	})

	origStart := startWorkforceBrowserFunc
	origBuild := buildWorkforceAuthFunc
	t.Cleanup(func() {
		startWorkforceBrowserFunc = origStart
		buildWorkforceAuthFunc = origBuild
	})

	var gotStartProvider, gotStartProject string
	var gotBuildProject, gotBuildQuota string
	var adcCh chan<- []byte
	startWorkforceBrowserFunc = func(ctx context.Context, provider, project string) (*antigravity.WorkforceBrowserLogin, error) {
		gotStartProvider = provider
		gotStartProject = project
		login, resCh, _ := antigravity.NewTestWorkforceBrowserLogin(context.Background(), "https://auth.cloud.google/authorize?state="+state, state)
		adcCh = resCh
		return login, nil
	}
	buildWorkforceAuthFunc = func(_ context.Context, _ *http.Client, _ []byte, project, quota string) (*coreauth.Auth, error) {
		gotBuildProject = project
		gotBuildQuota = quota
		return &coreauth.Auth{
			ID:       "antigravity-workforce-license-proj-us-deadbeef.json",
			FileName: "antigravity-workforce-license-proj-us-deadbeef.json",
			Provider: "antigravity",
			Label:    "Antigravity Workforce (license-proj / us)",
			Metadata: map[string]any{
				"type":               "antigravity",
				"auth_method":        antigravity.WorkforceAuthMethod,
				"workforce_provider": workforceProvider,
				"project_id":         project,
				"quota_project_id":   quota,
				"region":             "us",
				"user_tier":          "gcp-ge-plus-tier",
				"client_id":          "new-client",
				"client_secret":      "new-secret",
				"access_token":       "new-access",
				"refresh_token":      "new-refresh",
				"expired":            time.Now().Add(time.Hour).Format(time.RFC3339),
			},
		}, nil
	}

	engine := gin.New()
	engine.POST("/oauth/antigravity-workforce/start", h.StartAntigravityWorkforceLogin)
	engine.GET("/oauth/status", h.GetAuthStatus)

	req := httptest.NewRequest(http.MethodPost, "/oauth/antigravity-workforce/start", strings.NewReader(`{"name":"`+fileName+`"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	engine.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("start status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	if gotStartProvider != workforceProvider || gotStartProject != licenseProject {
		t.Fatalf("start args = (%q, %q), want (%q, %q)", gotStartProvider, gotStartProject, workforceProvider, licenseProject)
	}

	// Simulate gcloud finishing the ADC exchange.
	adcCh <- []byte(`{"type":"external_account_authorized_user"}`)

	var persisted *coreauth.Auth
	select {
	case persisted = <-persistedCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for Workforce credential save")
	}

	if persisted.ID != fileName || persisted.FileName != fileName {
		t.Fatalf("persisted slot = (%q, %q), want (%q, %q)", persisted.ID, persisted.FileName, fileName, fileName)
	}
	if gotBuildProject != licenseProject || gotBuildQuota != quotaProject {
		t.Fatalf("build args = (%q, %q), want (%q, %q)", gotBuildProject, gotBuildQuota, licenseProject, quotaProject)
	}

	// Verify file updated in place, no duplicate created, and user settings preserved.
	entries, err := os.ReadDir(authDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != fileName {
		t.Fatalf("authDir entries = %d, want only %q", len(entries), fileName)
	}
	savedRaw, err := os.ReadFile(filePath)
	if err != nil {
		t.Fatal(err)
	}
	var saved map[string]any
	if err := json.Unmarshal(savedRaw, &saved); err != nil {
		t.Fatal(err)
	}
	for key, want := range map[string]any{
		"access_token":       "new-access",
		"refresh_token":      "new-refresh",
		"workforce_provider": workforceProvider,
		"quota_project_id":   quotaProject,
		"user_tier":          "gcp-ge-plus-tier",
		"prefix":             "team-a",
		"note":               "keep my note",
		"weight":             float64(7),
	} {
		if saved[key] != want {
			t.Errorf("saved[%q] = %#v, want %#v", key, saved[key], want)
		}
	}

	// Poll status until completed.
	deadline := time.Now().Add(2 * time.Second)
	for {
		statusReq := httptest.NewRequest(http.MethodGet, "/oauth/status?state="+state, nil)
		statusRec := httptest.NewRecorder()
		engine.ServeHTTP(statusRec, statusReq)
		var statusBody map[string]any
		_ = json.Unmarshal(statusRec.Body.Bytes(), &statusBody)
		if statusBody["status"] == "ok" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("status never reached ok: %s", statusRec.Body.String())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestStartAntigravityWorkforceLogin_ReauthValidation(t *testing.T) {
	gin.SetMode(gin.TestMode)
	const workforceProvider = "locations/global/workforcePools/corp-pool/providers/okta"

	authDir := t.TempDir()
	manager := coreauth.NewManager(nil, nil, nil)
	_, _ = manager.Register(t.Context(), &coreauth.Auth{
		ID:       "personal-agy.json",
		FileName: "personal-agy.json",
		Provider: "antigravity",
		Metadata: map[string]any{"type": "antigravity", "project_id": "p1"},
	})
	_, _ = manager.Register(t.Context(), &coreauth.Auth{
		ID:       "legacy-wif.json",
		FileName: "legacy-wif.json",
		Provider: "antigravity",
		Metadata: map[string]any{
			"type":        "antigravity",
			"auth_method": antigravity.WorkforceAuthMethod,
			"project_id":  "legacy-proj",
		},
	})
	_, _ = manager.Register(t.Context(), &coreauth.Auth{
		ID:       "saved-wif.json",
		FileName: "saved-wif.json",
		Provider: "antigravity",
		Metadata: map[string]any{
			"type":               "antigravity",
			"auth_method":        antigravity.WorkforceAuthMethod,
			"workforce_provider": workforceProvider,
			"project_id":         "saved-proj",
		},
	})

	h := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: authDir}, manager)
	engine := gin.New()
	engine.POST("/oauth/antigravity-workforce/start", h.StartAntigravityWorkforceLogin)

	cases := []struct {
		name     string
		body     string
		wantCode int
	}{
		{"missing target", `{"name":"missing.json"}`, http.StatusNotFound},
		{"non-workforce target", `{"name":"personal-agy.json"}`, http.StatusBadRequest},
		{"legacy without provider", `{"name":"legacy-wif.json"}`, http.StatusBadRequest},
		{"provider mismatch", `{"name":"saved-wif.json","workforce_provider":"locations/global/workforcePools/other/providers/idp"}`, http.StatusBadRequest},
		{"project mismatch", `{"name":"saved-wif.json","project_id":"other-proj"}`, http.StatusBadRequest},
		{"auth_index without name", `{"auth_index":"abc"}`, http.StatusBadRequest},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/oauth/antigravity-workforce/start", strings.NewReader(tc.body))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			engine.ServeHTTP(rec, req)
			if rec.Code != tc.wantCode {
				t.Fatalf("status = %d, want %d; body=%s", rec.Code, tc.wantCode, rec.Body.String())
			}
		})
	}
}
