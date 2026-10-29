package caddy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/lb/control-plane/internal/domain"
)

type Client struct {
	adminURL   string
	httpClient *http.Client
}

func NewClient(adminURL string, timeout time.Duration) *Client {
	if adminURL == "" {
		adminURL = "http://127.0.0.1:2019"
	}
	if timeout == 0 {
		timeout = 10 * time.Second
	}
	return &Client{
		adminURL: strings.TrimRight(adminURL, "/"),
		httpClient: &http.Client{
			Timeout: timeout,
		},
	}
}

type CaddyErrorResponse struct {
	Error   string `json:"error"`
	Details string `json:"details,omitempty"`
}

// PushConfig pushes the compiled CaddyConfig JSON to http://<VM_IP>:2019/load.
// A 4xx answer wraps domain.ErrConfigRejected; anything else wraps domain.ErrProviderFailure.
func (c *Client) PushConfig(ctx context.Context, jsonData []byte) error {
	url := fmt.Sprintf("%s/load", c.adminURL)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(jsonData))
	if err != nil {
		return fmt.Errorf("failed to create caddy request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("%w: caddy admin api unreachable at %s: %v", domain.ErrProviderFailure, c.adminURL, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusOK {
		return nil
	}

	kind := domain.ErrProviderFailure
	if resp.StatusCode >= 400 && resp.StatusCode < 500 {
		kind = domain.ErrConfigRejected
	}
	respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	var caddyErr CaddyErrorResponse
	if jsonErr := json.Unmarshal(respBytes, &caddyErr); jsonErr == nil && caddyErr.Error != "" {
		return fmt.Errorf("%w (status %d): %s", kind, resp.StatusCode, caddyErr.Error)
	}
	return fmt.Errorf("%w (status %d): %s", kind, resp.StatusCode, strings.TrimSpace(string(respBytes)))
}

// GetConfig returns the config Caddy is currently running.
func (c *Client) GetConfig(ctx context.Context) ([]byte, error) {
	status, body, err := c.DirectRequest(ctx, http.MethodGet, "/config/", nil)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", domain.ErrProviderFailure, err)
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("%w: caddy returned status %d for GET /config/", domain.ErrProviderFailure, status)
	}
	return body, nil
}

// Ping checks if Caddy Admin API is alive and reachable.
func (c *Client) Ping(ctx context.Context) error {
	url := fmt.Sprintf("%s/config/", c.adminURL)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return fmt.Errorf("caddy responded with status: %d", resp.StatusCode)
	}
	return nil
}

// DirectRequest proxies an arbitrary HTTP request directly to Caddy's Admin API.
// e.g. method: "PATCH", subPath: "/config/apps/http/...", body: [...]
func (c *Client) DirectRequest(ctx context.Context, method, subPath string, body []byte) (int, []byte, error) {
	if !strings.HasPrefix(subPath, "/") {
		subPath = "/" + subPath
	}
	url := fmt.Sprintf("%s%s", c.adminURL, subPath)

	var bodyReader io.Reader
	if len(body) > 0 {
		bodyReader = bytes.NewReader(body)
	}

	req, err := http.NewRequestWithContext(ctx, method, url, bodyReader)
	if err != nil {
		return 0, nil, fmt.Errorf("failed to create caddy direct request: %w", err)
	}
	if len(body) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("caddy admin api unreachable at %s: %w", url, err)
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return resp.StatusCode, nil, fmt.Errorf("failed to read caddy response: %w", err)
	}

	return resp.StatusCode, respBytes, nil
}
