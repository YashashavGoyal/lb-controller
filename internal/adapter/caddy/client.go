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
func (c *Client) PushConfig(ctx context.Context, jsonData []byte) error {
	url := fmt.Sprintf("%s/load", c.adminURL)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewBuffer(jsonData))
	if err != nil {
		return fmt.Errorf("failed to create caddy request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("caddy admin api unreachable at %s: %w", c.adminURL, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		respBytes, _ := io.ReadAll(resp.Body)
		var caddyErr CaddyErrorResponse
		if jsonErr := json.Unmarshal(respBytes, &caddyErr); jsonErr == nil && caddyErr.Error != "" {
			return fmt.Errorf("caddy rejected config (status %d): %s (details: %s)", resp.StatusCode, caddyErr.Error, caddyErr.Details)
		}
		return fmt.Errorf("caddy rejected config (status %d): %s", resp.StatusCode, string(respBytes))
	}

	return nil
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
		bodyReader = bytes.NewBuffer(body)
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
