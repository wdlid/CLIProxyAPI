package auth

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/antigravity"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

// BuildAntigravityWorkforceAuth exchanges Workforce user ADC and resolves the assigned license.
// Pass a quota project to override ADC's quota project for browser sign-in.
func BuildAntigravityWorkforceAuth(ctx context.Context, client *http.Client, adcJSON []byte, project, quotaProject string) (*coreauth.Auth, error) {
	adc, err := antigravity.ParseWorkforceADC(adcJSON)
	if err != nil {
		return nil, err
	}
	if quotaProject != "" {
		if _, err := antigravity.ValidateWorkforceLoginInput(adc.Audience, quotaProject); err != nil {
			return nil, err
		}
		adc.QuotaProject = quotaProject
	}
	token, err := antigravity.RefreshWorkforceToken(ctx, client, adc.ClientID, adc.ClientSecret, adc.RefreshToken)
	if err != nil {
		return nil, err
	}
	result, err := antigravity.NewAntigravityAuth(nil, client).FetchWorkforceLicense(ctx, token.AccessToken, adc.QuotaProject, project)
	if err != nil {
		return nil, err
	}

	provider, err := antigravity.NormalizeWorkforceProvider(adc.Audience)
	if err != nil {
		return nil, err
	}
	audienceHash := sha256.Sum256([]byte(adc.Audience))
	name := fmt.Sprintf("antigravity-workforce-%s-%s-%x.json", result.ProjectID, result.Region, audienceHash[:4])
	label := fmt.Sprintf("Antigravity Workforce (%s / %s)", result.ProjectID, result.Region)
	return &coreauth.Auth{
		ID:       name,
		FileName: name,
		Provider: "antigravity",
		Label:    label,
		Metadata: map[string]any{
			"type":               "antigravity",
			"auth_method":        antigravity.WorkforceAuthMethod,
			"workforce_provider": provider,
			"label":              label,
			"project_id":         result.ProjectID,
			"region":             result.Region,
			"user_tier":          result.Tier,
			"quota_project_id":   adc.QuotaProject,
			"client_id":          adc.ClientID,
			"client_secret":      adc.ClientSecret,
			"access_token":       token.AccessToken,
			"refresh_token":      token.RefreshToken,
			"expired":            token.Expiry.Format(time.RFC3339),
		},
	}, nil
}
