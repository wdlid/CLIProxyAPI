package antigravity

import (
	"context"
	"net/url"
	"testing"
)

func TestWorkforceBootstrapURLPreservesGcloudPKCEAndState(t *testing.T) {
	provider := "locations/global/workforcePools/test-pool/providers/test-provider"
	partial := `gcloud auth application-default login --remote-bootstrap="https://auth.cloud.google/authorize?` + url.Values{
		"provider_name": {provider}, "response_type": {"code"}, "state": {"session-state"},
		"code_challenge": {"pkce-challenge"}, "code_challenge_method": {"S256"}, "token_usage": {"remote"},
	}.Encode() + `"`
	link, err := url.Parse(workforceBootstrapURL(partial, provider))
	if err != nil || link.Host != "auth.cloud.google" {
		t.Fatalf("invalid Google sign-in link: %v", err)
	}
	params := link.Query()
	if params.Get("redirect_uri") != workforceRedirectURI || params.Get("state") != "session-state" || params.Get("code_challenge") != "pkce-challenge" || params.Get("token_usage") != "remote" {
		t.Fatal("sign-in link lost gcloud's PKCE or session parameters")
	}
	if workforceBootstrapURL(partial, provider+"-other") != "" {
		t.Fatal("sign-in link accepted for another provider")
	}
}

func TestWorkforceCallbackOnlyAcceptsMatchingLoopbackURLOnce(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	login := &WorkforceBrowserLogin{State: "session-state", ctx: ctx, cancel: cancel, callback: make(chan string, 1)}
	for _, invalid := range []string{
		"https://example.test/?code=example&state=session-state",
		"http://localhost:8185/?code=example&state=session-state",
		"http://localhost:8085/other?code=example&state=session-state",
		"http://localhost:8085/?code=example&state=other",
		"http://localhost:8085/?code=example&state=session-state&state=other",
		"http://localhost:8085/?state=session-state",
	} {
		if err := login.Submit(invalid); err == nil {
			t.Errorf("accepted callback %q", invalid)
		}
	}
	valid := "http://localhost:8085/?code=example&state=session-state"
	if err := login.Submit(valid); err != nil {
		t.Fatal(err)
	}
	select {
	case callback := <-login.callback:
		if callback != "https://localhost:8085/?code=example&state=session-state" {
			t.Fatal("gcloud callback was not normalized to its expected scheme")
		}
	default:
		t.Fatal("valid callback was not delivered")
	}
	if err := login.Submit(valid); err == nil {
		t.Fatal("accepted replayed callback")
	}
}
