package management

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/antigravity"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/util"
	sdkAuth "github.com/router-for-me/CLIProxyAPI/v8/sdk/auth"
)

const antigravityWorkforceProvider = "antigravity-workforce"

var workforceLoginSlots = make(chan struct{}, 4)

func (h *Handler) StartAntigravityWorkforceLogin(c *gin.Context) {
	var input struct {
		WorkforceProvider string `json:"workforce_provider"`
		ProjectID         string `json:"project_id"`
	}
	if err := c.ShouldBindJSON(&input); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid Workforce sign-in request"})
		return
	}
	project := strings.TrimSpace(input.ProjectID)
	provider, err := antigravity.ValidateWorkforceLoginInput(input.WorkforceProvider, project)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	h.mu.Lock()
	cfg := h.cfg
	h.mu.Unlock()
	if cfg == nil || cfg.Home.Enabled {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "Workforce sign-in requires standalone CPA"})
		return
	}
	select {
	case workforceLoginSlots <- struct{}{}:
	default:
		c.JSON(http.StatusTooManyRequests, gin.H{"error": "too many active Workforce sign-ins"})
		return
	}
	login, err := antigravity.StartWorkforceBrowserLogin(c.Request.Context(), provider, project)
	if err != nil {
		<-workforceLoginSlots
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": err.Error()})
		return
	}
	if err := ValidateOAuthState(login.State); err != nil {
		login.Cancel()
		<-workforceLoginSlots
		c.JSON(http.StatusBadGateway, gin.H{"error": "gcloud returned an invalid sign-in state"})
		return
	}
	RegisterOAuthSession(login.State, antigravityWorkforceProvider)
	h.workforceLogins.Store(login.State, login)
	ctx := PopulateAuthContext(login.Context(), c)
	go func() {
		defer func() { <-workforceLoginSlots }()
		defer h.workforceLogins.Delete(login.State)
		defer login.Cancel()
		adc, err := login.WaitADC()
		if err != nil {
			SetOAuthSessionError(login.State, err.Error())
			return
		}
		ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		client := util.SetProxy(&cfg.SDKConfig, &http.Client{
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		})
		record, err := sdkAuth.BuildAntigravityWorkforceAuth(ctx, client, adc, project, project)
		if err != nil {
			message := err.Error()
			var upstream *antigravity.HTTPStatusError
			if errors.As(err, &upstream) {
				message = fmt.Sprintf("Google rejected Workforce credentials or license lookup (HTTP %d); check project access and quota permissions", upstream.StatusCode())
			}
			SetOAuthSessionError(login.State, message)
			return
		}
		if ctx.Err() != nil || guardOAuthSessionPendingForSave(login.State, antigravityWorkforceProvider) != nil {
			SetOAuthSessionError(login.State, "Workforce sign-in expired before saving the credential")
			return
		}
		if _, err := h.saveTokenRecord(ctx, record); err != nil {
			SetOAuthSessionError(login.State, "Failed to save Workforce credential")
			return
		}
		CompleteOAuthSession(login.State)
	}()
	c.JSON(http.StatusOK, gin.H{"status": "ok", "url": login.URL, "state": login.State})
}

func (h *Handler) SubmitAntigravityWorkforceCallback(c *gin.Context) {
	var input struct {
		State       string `json:"state"`
		RedirectURL string `json:"redirect_url"`
	}
	if err := c.ShouldBindJSON(&input); err != nil || ValidateOAuthState(input.State) != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid Workforce callback request"})
		return
	}
	value, ok := h.workforceLogins.Load(input.State)
	if !ok || !IsOAuthSessionPending(input.State, antigravityWorkforceProvider) {
		c.JSON(http.StatusConflict, gin.H{"error": "Workforce sign-in is no longer pending"})
		return
	}
	if err := value.(*antigravity.WorkforceBrowserLogin).Submit(strings.TrimSpace(input.RedirectURL)); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"status": "ok"})
}
