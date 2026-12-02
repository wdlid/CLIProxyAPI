package cmd

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/util"
	sdkAuth "github.com/router-for-me/CLIProxyAPI/v8/sdk/auth"
)

// DoAntigravityWorkforceImport saves an assigned Enterprise credential from gcloud workforce ADC.
func DoAntigravityWorkforceImport(cfg *config.Config, path, project string) (string, error) {
	if cfg == nil || cfg.Home.Enabled {
		return "", fmt.Errorf("workforce import requires a standalone CPA configuration")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read workforce ADC: %w", err)
	}
	authDir, err := util.ResolveAuthDir(cfg.AuthDir)
	if err != nil {
		return "", fmt.Errorf("resolve auth directory: %w", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	client := util.SetProxy(&cfg.SDKConfig, &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	})
	record, err := sdkAuth.BuildAntigravityWorkforceAuth(ctx, client, data, strings.TrimSpace(project), "")
	if err != nil {
		return "", err
	}
	store := sdkAuth.GetTokenStore()
	if setter, ok := store.(interface{ SetBaseDir(string) }); ok {
		setter.SetBaseDir(authDir)
	}
	return store.Save(ctx, record)
}
