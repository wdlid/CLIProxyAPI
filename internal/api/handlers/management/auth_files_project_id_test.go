package management

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func TestListAuthFiles_IncludesProjectIDFromManager(t *testing.T) {
	t.Setenv("MANAGEMENT_PASSWORD", "")

	authDir := t.TempDir()
	fileName := "antigravity-user@example.com-project-a.json"
	filePath := filepath.Join(authDir, fileName)
	if errWrite := os.WriteFile(filePath, []byte(`{"type":"antigravity","email":"user@example.com","project_id":"project-a"}`), 0o600); errWrite != nil {
		t.Fatalf("failed to write auth file: %v", errWrite)
	}

	manager := coreauth.NewManager(nil, nil, nil)
	record := &coreauth.Auth{
		ID:       fileName,
		FileName: fileName,
		Provider: "antigravity",
		Status:   coreauth.StatusActive,
		Attributes: map[string]string{
			"path": filePath,
		},
		Metadata: map[string]any{
			"type":       "antigravity",
			"email":      "user@example.com",
			"project_id": "project-a",
		},
	}
	if _, errRegister := manager.Register(context.Background(), record); errRegister != nil {
		t.Fatalf("failed to register auth record: %v", errRegister)
	}

	h := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: authDir}, manager)
	h.tokenStore = &memoryAuthStore{}

	entry := firstAuthFileEntry(t, h)
	if got := entry["project_id"]; got != "project-a" {
		t.Fatalf("expected project_id %q, got %#v", "project-a", got)
	}
}

func TestListAuthFilesFromDisk_IncludesProjectID(t *testing.T) {
	t.Setenv("MANAGEMENT_PASSWORD", "")

	authDir := t.TempDir()
	filePath := filepath.Join(authDir, "antigravity-user@example.com-project-a.json")
	if errWrite := os.WriteFile(filePath, []byte(`{"type":"antigravity","email":"user@example.com","project_id":"project-a"}`), 0o600); errWrite != nil {
		t.Fatalf("failed to write auth file: %v", errWrite)
	}

	h := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: authDir}, nil)

	entry := firstAuthFileEntry(t, h)
	if got := entry["project_id"]; got != "project-a" {
		t.Fatalf("expected project_id %q, got %#v", "project-a", got)
	}
}

func TestListAuthFiles_IncludesWebsocketsFromManager(t *testing.T) {
	t.Setenv("MANAGEMENT_PASSWORD", "")

	authDir := t.TempDir()
	fileName := "codex-user@example.com-pro.json"
	filePath := filepath.Join(authDir, fileName)
	if errWrite := os.WriteFile(filePath, []byte(`{"type":"codex","email":"user@example.com"}`), 0o600); errWrite != nil {
		t.Fatalf("failed to write auth file: %v", errWrite)
	}

	manager := coreauth.NewManager(nil, nil, nil)
	record := &coreauth.Auth{
		ID:       fileName,
		FileName: fileName,
		Provider: "codex",
		Status:   coreauth.StatusActive,
		Attributes: map[string]string{
			"path":       filePath,
			"websockets": "true",
		},
		Metadata: map[string]any{
			"type": "codex",
		},
	}
	if _, errRegister := manager.Register(context.Background(), record); errRegister != nil {
		t.Fatalf("failed to register auth record: %v", errRegister)
	}

	h := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: authDir}, manager)
	h.tokenStore = &memoryAuthStore{}

	entry := firstAuthFileEntry(t, h)
	if got := entry["websockets"]; got != true {
		t.Fatalf("expected websockets true, got %#v", got)
	}
}

func TestListAuthFilesFromDisk_IncludesWebsockets(t *testing.T) {
	t.Setenv("MANAGEMENT_PASSWORD", "")

	authDir := t.TempDir()
	filePath := filepath.Join(authDir, "codex-user@example.com-pro.json")
	if errWrite := os.WriteFile(filePath, []byte(`{"type":"codex","email":"user@example.com","websockets":false}`), 0o600); errWrite != nil {
		t.Fatalf("failed to write auth file: %v", errWrite)
	}

	h := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: authDir}, nil)

	entry := firstAuthFileEntry(t, h)
	if got := entry["websockets"]; got != false {
		t.Fatalf("expected websockets false, got %#v", got)
	}
}

func TestV8CredentialsDistinguishEnterpriseAntigravityQuota(t *testing.T) {
	const workforceProvider = "locations/global/workforcePools/test-pool/providers/test-provider"
	for _, tc := range []struct {
		name              string
		meta              map[string]any
		want              string
		wantAuthMethod    string
		wantWorkforceProv string
	}{
		{
			name: "Workforce with provider",
			meta: map[string]any{
				"type":               "antigravity",
				"auth_method":        "workforce",
				"workforce_provider": workforceProvider,
				"access_token":       "test-token",
			},
			want:              "enterprise",
			wantAuthMethod:    "workforce",
			wantWorkforceProv: workforceProvider,
		},
		{
			name:              "Workforce legacy without provider",
			meta:              map[string]any{"type": "antigravity", "auth_method": "workforce", "access_token": "test-token"},
			want:              "enterprise",
			wantAuthMethod:    "workforce",
			wantWorkforceProv: "",
		},
		{
			name: "Enterprise Google login",
			meta: map[string]any{"type": "antigravity", "user_tier": "gcp-ge-plus-tier"},
			want: "enterprise",
		},
		{
			name: "personal",
			meta: map[string]any{"type": "antigravity", "user_tier": "g1-pro-tier"},
			want: "",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			authDir := t.TempDir()
			path := filepath.Join(authDir, "test.json")
			data, err := json.Marshal(tc.meta)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, data, 0o600); err != nil {
				t.Fatal(err)
			}
			manager := coreauth.NewManager(nil, nil, nil)
			if _, err := manager.Register(t.Context(), &coreauth.Auth{
				ID: "test.json", FileName: "test.json", Provider: "antigravity", Metadata: tc.meta,
				Attributes: map[string]string{"path": path},
			}); err != nil {
				t.Fatal(err)
			}
			for _, source := range []*coreauth.Manager{nil, manager} {
				h := &Handler{cfg: &config.Config{AuthDir: authDir}, authManager: source}
				entry := firstAuthFileEntryForVersion(t, h, true)
				if got, _ := entry["antigravity_quota_mode"].(string); got != tc.want {
					t.Fatalf("quota mode = %q, want %q", got, tc.want)
				}
				if got, _ := entry["auth_method"].(string); got != tc.wantAuthMethod {
					t.Fatalf("auth_method = %q, want %q", got, tc.wantAuthMethod)
				}
				if got, _ := entry["workforce_provider"].(string); got != tc.wantWorkforceProv {
					t.Fatalf("workforce_provider = %q, want %q", got, tc.wantWorkforceProv)
				}
				if _, leaked := entry["access_token"]; leaked {
					t.Fatal("listing quota mode exposed the access token")
				}
			}
		})
	}
}

func firstAuthFileEntry(t *testing.T, h *Handler) map[string]any {
	t.Helper()
	return firstAuthFileEntryForVersion(t, h, false)
}

func firstAuthFileEntryForVersion(t *testing.T, h *Handler, v8 bool) map[string]any {
	t.Helper()

	rec := httptest.NewRecorder()
	ginCtx, _ := gin.CreateTestContext(rec)
	ginCtx.Request = httptest.NewRequest(http.MethodGet, "/v0/management/auth-files", nil)
	if v8 {
		ginCtx.Request = httptest.NewRequest(http.MethodGet, "/v8/management/credentials", nil)
		ginCtx.Set(ConfigV8ContextKey, true)
	}

	h.ListAuthFiles(ginCtx)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected list status %d, got %d with body %s", http.StatusOK, rec.Code, rec.Body.String())
	}

	var payload map[string]any
	if errUnmarshal := json.Unmarshal(rec.Body.Bytes(), &payload); errUnmarshal != nil {
		t.Fatalf("failed to decode list payload: %v", errUnmarshal)
	}
	filesRaw, ok := payload["files"].([]any)
	if !ok {
		t.Fatalf("expected files array, payload: %#v", payload)
	}
	if len(filesRaw) != 1 {
		t.Fatalf("expected 1 auth entry, got %d", len(filesRaw))
	}
	fileEntry, ok := filesRaw[0].(map[string]any)
	if !ok {
		t.Fatalf("expected file entry object, got %#v", filesRaw[0])
	}
	return fileEntry
}
