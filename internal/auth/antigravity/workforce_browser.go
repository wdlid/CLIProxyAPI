package antigravity

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"
)

const (
	workforceProviderPrefix = "//iam.googleapis.com/"
	workforceAuthorizeURL   = "https://auth.cloud.google/authorize"
	workforceRedirectURI    = "http://localhost:8085/"
	WorkforceLoginTTL       = 5 * time.Minute
)

var ErrWorkforceGcloudUnavailable = errors.New("Google Cloud CLI (gcloud) must be installed on the CPA server")

// ValidateWorkforceLoginInput accepts the resource name from Antigravity's WIF Config field.
func ValidateWorkforceLoginInput(provider, project string) (string, error) {
	provider, err := NormalizeWorkforceProvider(provider)
	if err != nil {
		return "", err
	}
	if !ValidWorkforceProject(project) {
		return "", errors.New("a Google Cloud project ID is required")
	}
	return provider, nil
}

type WorkforceBrowserLogin struct {
	URL       string
	State     string
	ctx       context.Context
	cancel    context.CancelFunc
	callback  chan string
	result    chan []byte
	submitted atomic.Bool
}

// StartWorkforceBrowserLogin uses gcloud's remote bootstrap flow. The child owns PKCE and
// token exchange. CPA adds the loopback redirect that gcloud's browser-side helper would add.
func StartWorkforceBrowserLogin(ctx context.Context, provider, project string) (*WorkforceBrowserLogin, error) {
	provider, err := ValidateWorkforceLoginInput(provider, project)
	if err != nil {
		return nil, err
	}
	executable, err := exec.LookPath("gcloud")
	if err != nil {
		return nil, ErrWorkforceGcloudUnavailable
	}
	return startWorkforceBrowserLogin(ctx, executable, provider)
}

func startWorkforceBrowserLogin(ctx context.Context, executable, provider string) (*WorkforceBrowserLogin, error) {
	dir, err := os.MkdirTemp("", "cpa-workforce-")
	if err != nil {
		return nil, errors.New("could not create isolated Workforce login directory")
	}
	configPath := filepath.Join(dir, "workforce-login.json")
	data, _ := json.Marshal(map[string]string{
		"type": "external_account_authorized_user_login_config", "audience": workforceProviderPrefix + provider,
		"auth_url": workforceAuthorizeURL, "token_url": workforceTokenURL,
		"token_info_url": "https://sts.googleapis.com/v1/introspect", "universe_domain": "googleapis.com",
		"universe_cloud_web_domain": "cloud.google",
	})
	if err := os.WriteFile(configPath, data, 0o600); err != nil {
		_ = os.RemoveAll(dir)
		return nil, errors.New("could not write Workforce login configuration")
	}
	flowCtx, cancel := context.WithTimeout(context.Background(), WorkforceLoginTTL)
	login := &WorkforceBrowserLogin{ctx: flowCtx, cancel: cancel, callback: make(chan string, 1), result: make(chan []byte, 1)}
	ready := make(chan string, 1)
	go login.run(executable, provider, dir, configPath, ready)
	startCtx, stop := context.WithTimeout(ctx, 15*time.Second)
	defer stop()
	select {
	case link, ok := <-ready:
		if ok {
			login.URL = link
			u, _ := url.Parse(link)
			login.State = u.Query().Get("state")
			return login, nil
		}
	case <-startCtx.Done():
	}
	cancel()
	return nil, errors.New("gcloud did not return a Workforce sign-in link")
}

func (login *WorkforceBrowserLogin) run(executable, provider, dir, configPath string, ready chan<- string) {
	defer os.RemoveAll(dir)
	defer close(login.result)
	defer close(ready)
	cmd := exec.CommandContext(login.ctx, executable, "auth", "application-default", "login",
		"--no-browser", "--disable-quota-project", "--login-config="+configPath)
	cmd.Dir = dir
	for _, entry := range os.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		key = strings.ToUpper(key)
		if !strings.HasPrefix(key, "CLOUDSDK_") && key != "GOOGLE_APPLICATION_CREDENTIALS" && !strings.HasPrefix(key, "OAUTHLIB_") {
			cmd.Env = append(cmd.Env, entry)
		}
	}
	cmd.Env = append(cmd.Env, "CLOUDSDK_CONFIG="+dir, "CLOUDSDK_CORE_DISABLE_PROMPTS=1", "CLOUDSDK_COMPONENT_MANAGER_DISABLE_UPDATE_CHECK=1")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return
	}
	defer stdin.Close()
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return
	}
	if err := cmd.Start(); err != nil {
		return
	}
	processDone := make(chan struct{})
	defer close(processDone)
	go func() {
		defer stdin.Close()
		select {
		case callback := <-login.callback:
			_, _ = io.WriteString(stdin, callback+"\n")
		case <-login.ctx.Done():
		case <-processDone:
		}
	}()
	scanner := bufio.NewScanner(stderr)
	announced := false
	for scanner.Scan() {
		if announced {
			continue
		}
		if link := workforceBootstrapURL(scanner.Text(), provider); link != "" {
			ready <- link
			announced = true
		}
	}
	if scanner.Err() != nil {
		login.cancel()
	}
	if err := cmd.Wait(); err != nil || login.ctx.Err() != nil || !announced || !login.submitted.Load() {
		return
	}
	if adc, err := os.ReadFile(filepath.Join(dir, "application_default_credentials.json")); err == nil {
		login.result <- adc
	}
}

func workforceBootstrapURL(line, provider string) string {
	_, tail, ok := strings.Cut(line, `--remote-bootstrap="`)
	if !ok {
		return ""
	}
	raw, _, ok := strings.Cut(tail, `"`)
	u, err := url.Parse(raw)
	if !ok || err != nil || u.User != nil || u.Fragment != "" || u.Scheme != "https" || u.Host != "auth.cloud.google" || u.EscapedPath() != "/authorize" {
		return ""
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil || q.Get("provider_name") != provider || q.Get("response_type") != "code" ||
		q.Get("state") == "" || q.Get("code_challenge") == "" || q.Get("code_challenge_method") != "S256" {
		return ""
	}
	q.Set("redirect_uri", workforceRedirectURI)
	u.RawQuery = q.Encode()
	return u.String()
}

func (login *WorkforceBrowserLogin) Submit(raw string) error {
	if len(raw) > 8192 || strings.ContainsAny(raw, "\r\n") {
		return errors.New("invalid Workforce callback URL")
	}
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.Scheme != "http" || u.Host != "localhost:8085" || u.EscapedPath() != "/" || u.Fragment != "" {
		return errors.New("paste the complete http://localhost:8085/ callback URL from your browser")
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil || len(q["state"]) != 1 || q.Get("state") != login.State {
		return errors.New("Workforce callback does not belong to this sign-in attempt")
	}
	if q.Get("error") != "" {
		login.Cancel()
		return errors.New("Google did not authorize this Workforce sign-in; start a new attempt")
	}
	if len(q["code"]) != 1 || q.Get("code") == "" {
		return errors.New("Workforce callback is missing an authorization code")
	}
	if login.ctx.Err() != nil || !login.submitted.CompareAndSwap(false, true) {
		return errors.New("Workforce sign-in is no longer accepting callbacks")
	}
	// gcloud's browser-side helper passes the response with an https scheme to
	// OAuthlib. No request is sent to this URL; gcloud exchanges the code at STS.
	u.Scheme = "https"
	login.callback <- u.String()
	return nil
}

func (login *WorkforceBrowserLogin) Cancel() { login.cancel() }

func (login *WorkforceBrowserLogin) Context() context.Context { return login.ctx }

// NewTestWorkforceBrowserLogin constructs a WorkforceBrowserLogin controlled by channels for unit tests.
func NewTestWorkforceBrowserLogin(ctx context.Context, rawURL, state string) (*WorkforceBrowserLogin, chan<- []byte, <-chan string) {
	flowCtx, cancel := context.WithCancel(ctx)
	cb := make(chan string, 1)
	res := make(chan []byte, 1)
	return &WorkforceBrowserLogin{
		URL:      rawURL,
		State:    state,
		ctx:      flowCtx,
		cancel:   cancel,
		callback: cb,
		result:   res,
	}, res, cb
}

func (login *WorkforceBrowserLogin) WaitADC() ([]byte, error) {
	if adc, ok := <-login.result; ok {
		return adc, nil
	}
	if errors.Is(login.ctx.Err(), context.DeadlineExceeded) {
		return nil, errors.New("Workforce sign-in expired; generate a new link")
	}
	return nil, errors.New("Workforce sign-in did not complete; generate a new link and try again")
}
