package cmd

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/antigravity"
	sdkAuth "github.com/router-for-me/CLIProxyAPI/v8/sdk/auth"
)

const testWorkforceADC = `{
  "type":"external_account_authorized_user",
  "audience":"//iam.googleapis.com/locations/global/workforcePools/test-pool/providers/test-provider",
  "token_url":"https://sts.googleapis.com/v1/oauthtoken",
  "client_id":"test-client",
  "client_secret":"test-secret",
  "refresh_token":"original-refresh",
  "quota_project_id":"quota-project"
}`

type workforceImportTransport func(*http.Request) (*http.Response, error)

func (rt workforceImportTransport) RoundTrip(r *http.Request) (*http.Response, error) { return rt(r) }

func workforceImportResponse(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(body))}
}

func TestBuildAntigravityWorkforceAuth(t *testing.T) {
	client := &http.Client{Transport: workforceImportTransport(func(r *http.Request) (*http.Response, error) {
		switch r.URL.String() {
		case "https://sts.googleapis.com/v1/oauthtoken":
			id, secret, ok := r.BasicAuth()
			if err := r.ParseForm(); err != nil {
				t.Fatal(err)
			}
			if r.Method != http.MethodPost || !ok || id != "test-client" || secret != "test-secret" || r.Form.Get("refresh_token") != "original-refresh" || r.Form.Get("grant_type") != "refresh_token" {
				t.Fatal("incorrect STS refresh request")
			}
			return workforceImportResponse(200, `{"access_token":"workforce-access","refresh_token":"rotated-refresh","expires_in":3600}`), nil
		case "https://businessaicode.googleapis.com/v1beta:fetchLicenses":
			if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer workforce-access" || r.Header.Get("X-Goog-User-Project") != "quota-project" {
				t.Fatal("license request used wrong credential or quota project")
			}
			return workforceImportResponse(200, `{"licenses":[
				{"userTier":"gcp-ge-standard-tier","projectId":"other-project","location":"us"},
				{"userTier":"gcp-ge-plus-tier","projectId":"license-project","location":"eu"}
			]}`), nil
		default:
			t.Fatalf("unexpected upstream: %s", r.URL)
			return nil, nil
		}
	})}

	auth, err := sdkAuth.BuildAntigravityWorkforceAuth(t.Context(), client, []byte(testWorkforceADC), "license-project", "")
	if err != nil {
		t.Fatal(err)
	}
	if auth.Provider != "antigravity" || !antigravity.IsWorkforceAuth(auth.Metadata) ||
		auth.Metadata["workforce_provider"] != "locations/global/workforcePools/test-pool/providers/test-provider" ||
		auth.Metadata["refresh_token"] != "rotated-refresh" || auth.Metadata["project_id"] != "license-project" ||
		auth.Metadata["region"] != "eu" || auth.Metadata["user_tier"] != "gcp-ge-plus-tier" {
		t.Fatal("imported credential did not preserve rotated token, workforce provider, and selected Enterprise license")
	}
	if _, haveExpiry := auth.ExpirationTime(); !haveExpiry {
		t.Fatal("imported credential has no expiry")
	}
	for _, tt := range []struct{ project, errorText string }{
		{"", "multiple workforce Enterprise licenses"},
		{"missing-project", "no assigned Antigravity Enterprise license"},
	} {
		if _, err := sdkAuth.BuildAntigravityWorkforceAuth(t.Context(), client, []byte(testWorkforceADC), tt.project, ""); err == nil || !strings.Contains(err.Error(), tt.errorText) {
			t.Errorf("import project %q error = %v, want %q", tt.project, err, tt.errorText)
		}
	}
}

func TestAntigravityWorkforceImportRejectsOtherCredentialsAndRedirects(t *testing.T) {
	calls := 0
	client := &http.Client{Transport: workforceImportTransport(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.URL.String() != "https://sts.googleapis.com/v1/oauthtoken" {
			t.Fatalf("sent credentials to unexpected endpoint %s", r.URL)
		}
		response := workforceImportResponse(http.StatusTemporaryRedirect, "")
		response.Header.Set("Location", "https://other.example/v1/oauthtoken")
		return response, nil
	})}
	for _, untrusted := range []string{
		strings.Replace(testWorkforceADC, "https://sts.googleapis.com", "https://other.example", 1),
		strings.Replace(testWorkforceADC, "external_account_authorized_user", "external_account", 1),
		strings.Replace(testWorkforceADC, "locations/global/workforcePools", "projects/123/locations/global/workloadIdentityPools", 1),
	} {
		if _, err := sdkAuth.BuildAntigravityWorkforceAuth(t.Context(), client, []byte(untrusted), "", ""); err == nil {
			t.Fatal("import accepted invalid ADC")
		}
	}
	if calls != 0 {
		t.Fatalf("invalid ADC triggered %d upstream calls", calls)
	}
	if _, err := sdkAuth.BuildAntigravityWorkforceAuth(t.Context(), client, []byte(testWorkforceADC), "", ""); err == nil || calls != 1 {
		t.Fatalf("STS redirect: error = %v, calls = %d", err, calls)
	}
}
