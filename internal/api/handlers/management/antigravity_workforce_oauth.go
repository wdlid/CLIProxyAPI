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
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

const antigravityWorkforceProvider = "antigravity-workforce"

var (
	workforceLoginSlots       = make(chan struct{}, 4)
	startWorkforceBrowserFunc = antigravity.StartWorkforceBrowserLogin
	buildWorkforceAuthFunc    = sdkAuth.BuildAntigravityWorkforceAuth
)

func (h *Handler) StartAntigravityWorkforceLogin(c *gin.Context) {
	var input struct {
		Name              string `json:"name"`
		AuthIndex         string `json:"auth_index"`
		WorkforceProvider string `json:"workforce_provider"`
		ProjectID         string `json:"project_id"`
	}
	if err := c.ShouldBindJSON(&input); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid Workforce sign-in request"})
		return
	}
	h.mu.Lock()
	cfg := h.cfg
	h.mu.Unlock()
	if cfg == nil || cfg.Home.Enabled {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "Workforce sign-in requires standalone CPA"})
		return
	}

	targetName := strings.TrimSpace(input.Name)
	targetAuthIndex := strings.TrimSpace(input.AuthIndex)
	providerInput := strings.TrimSpace(input.WorkforceProvider)
	project := strings.TrimSpace(input.ProjectID)
	quotaProject := ""
	var targetAuth *coreauth.Auth

	if targetName == "" && targetAuthIndex != "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "name is required when auth_index is provided"})
		return
	}
	if targetName != "" {
		if h.authManager == nil {
			c.JSON(http.StatusServiceUnavailable, gin.H{"error": "core auth manager unavailable"})
			return
		}
		found, ok := h.lookupAuthFile(targetName, targetAuthIndex)
		if !ok || found == nil {
			c.JSON(http.StatusNotFound, gin.H{"error": "auth file not found"})
			return
		}
		if isRuntimeOnlyAuth(found) || !strings.EqualFold(strings.TrimSpace(found.Provider), "antigravity") || !antigravity.IsWorkforceAuth(found.Metadata) {
			c.JSON(http.StatusBadRequest, gin.H{"error": "target credential is not an Antigravity Workforce credential"})
			return
		}
		targetAuth = found.Clone()
		if savedProvider := antigravity.WorkforceProviderFromMetadata(targetAuth.Metadata); savedProvider != "" {
			if providerInput != "" {
				normalizedInput, errNorm := antigravity.NormalizeWorkforceProvider(providerInput)
				if errNorm != nil {
					c.JSON(http.StatusBadRequest, gin.H{"error": errNorm.Error()})
					return
				}
				if normalizedInput != savedProvider {
					c.JSON(http.StatusBadRequest, gin.H{"error": "workforce_provider does not match the target credential"})
					return
				}
			}
			providerInput = savedProvider
		}
		if savedProject := authProjectID(targetAuth); savedProject != "" {
			if project != "" && project != savedProject {
				c.JSON(http.StatusBadRequest, gin.H{"error": "project_id does not match the target credential"})
				return
			}
			project = savedProject
		}
		if savedQuota, _ := targetAuth.Metadata["quota_project_id"].(string); antigravity.ValidWorkforceProject(savedQuota) {
			quotaProject = strings.TrimSpace(savedQuota)
		}
	}

	provider, err := antigravity.ValidateWorkforceLoginInput(providerInput, project)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if quotaProject == "" {
		quotaProject = project
	}

	select {
	case workforceLoginSlots <- struct{}{}:
	default:
		c.JSON(http.StatusTooManyRequests, gin.H{"error": "too many active Workforce sign-ins"})
		return
	}
	login, err := startWorkforceBrowserFunc(c.Request.Context(), provider, project)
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
		record, err := buildWorkforceAuthFunc(ctx, client, adc, project, quotaProject)
		if err != nil {
			message := err.Error()
			var upstream *antigravity.HTTPStatusError
			if errors.As(err, &upstream) {
				message = fmt.Sprintf("Google rejected Workforce credentials or license lookup (HTTP %d); check project access and quota permissions", upstream.StatusCode())
			}
			SetOAuthSessionError(login.State, message)
			return
		}
		if targetAuth != nil {
			// Verify the target credential still exists and has not been deleted before overwriting.
			if h.authManager != nil {
				if _, exists := h.authManager.GetByID(targetAuth.ID); !exists {
					SetOAuthSessionError(login.State, "Target Workforce credential no longer exists")
					return
				}
			}
			// Preserve the target file slot so re-authentication always updates the
			// existing credential in place (even if renamed) without creating a duplicate.
			targetFileName := strings.TrimSpace(targetAuth.FileName)
			if targetFileName == "" {
				targetFileName = strings.TrimSpace(targetAuth.ID)
			}
			if targetFileName != "" {
				record.FileName = targetFileName
			}
			if strings.TrimSpace(targetAuth.ID) != "" {
				record.ID = strings.TrimSpace(targetAuth.ID)
			}
			if targetPath := strings.TrimSpace(authAttribute(targetAuth, coreauth.AttributePath)); targetPath != "" {
				if record.Attributes == nil {
					record.Attributes = make(map[string]string)
				}
				record.Attributes[coreauth.AttributePath] = targetPath
			}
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
