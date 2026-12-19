// Package wslvault provides a Go client for the WSLVault secrets platform.
//
// # Quick start
//
//	import "github.com/bwalia/wslvault/sdks/go"
//
//	ctx := context.Background()
//
//	// Option A: start with a JWT token
//	client, err := wslvault.NewClient(wslvault.Config{
//	    Endpoint: "https://vault.example.com",
//	    Token:    "s.my-jwt-token",
//	    TenantID: "my-tenant-uuid",
//	})
//
//	// Option B: exchange a raw API key for a JWT (updates the client in-place)
//	client, err := wslvault.NewClient(wslvault.Config{Endpoint: "https://vault.example.com"})
//	if err != nil { ... }
//	if _, err := client.LoginWithAPIKey(ctx, "wslv_..."); err != nil { ... }
//
//	// Read a secret
//	secret, err := client.Secrets.Get(ctx, "prod/database/password")
//
//	// Encrypt with transit
//	enc, err := client.Transit.Encrypt(ctx, "my-key", "dGVzdA==")
//
// # Retry behaviour
//
// A request is retried up to Config.MaxRetries times, and only when repeating
// it cannot apply it twice:
//
//   - GET and DELETE: on network failures, timeouts and 408, 429, 500, 502,
//     503, 504.
//   - POST and PUT: only when it was never sent (the connection could not be
//     made), or when it was answered 429.
//
// A POST or PUT that timed out or got a 5xx is not retried: the server may have
// applied it, and a second secret write adds a second version. Retries use
// exponential backoff starting at 100 ms, doubling each attempt, capped at
// 10 s. A 429's Retry-After (in seconds) replaces the backoff; one longer than
// 10 s is not waited out, and the 429 is returned.
package wslvault

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// ---------------------------------------------------------------------------
// Retryable status codes
// ---------------------------------------------------------------------------

// retryableStatuses lists the HTTP status codes that represent transient
// server-side conditions which may resolve on retry. Only a GET or DELETE is
// retried on them, except 429, which refused the request without applying it.
var retryableStatuses = map[int]bool{
	http.StatusRequestTimeout:      true, // 408
	http.StatusTooManyRequests:     true, // 429
	http.StatusInternalServerError: true, // 500
	http.StatusBadGateway:          true, // 502
	http.StatusServiceUnavailable:  true, // 503
	http.StatusGatewayTimeout:      true, // 504
}

// ---------------------------------------------------------------------------
// Config
// ---------------------------------------------------------------------------

// Config holds the configuration options for a [Client].
type Config struct {
	// Endpoint is the base URL of the WSLVault gateway, e.g.
	// "https://vault.example.com". Required; must not be empty.
	Endpoint string

	// Token is the bearer JWT used for authentication. May be empty when the
	// client will authenticate via [Client.LoginWithAPIKey] before making other
	// requests.
	Token string

	// TenantID is the tenant UUID sent as the X-Tenant-Id header on every
	// request. Optional when operating at the platform level.
	TenantID string

	// Timeout is the per-request timeout. Defaults to 30 s when zero.
	Timeout time.Duration

	// MaxRetries is the maximum number of retry attempts for transient errors.
	// Zero disables retries; negative values are treated as zero.
	MaxRetries int

	// HTTPClient is the underlying [http.Client] used to execute requests.
	// When nil a default client with a 30-second timeout is used.
	HTTPClient *http.Client

	// Logger receives structured debug messages. When nil log output is
	// suppressed.
	Logger *slog.Logger
}

// ---------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------

// Client is the WSLVault API client.
//
// Namespaced sub-clients are exposed as fields; all methods accept a
// [context.Context] as their first argument.
//
//	client.Secrets.Get(ctx, "path/to/secret")
//	client.Transit.Encrypt(ctx, "my-key", base64Plaintext)
//	client.Tenants.Create(ctx, req)
type Client struct {
	endpoint   string
	token      string
	tenantID   string
	timeout    time.Duration
	maxRetries int
	http       *http.Client
	log        *slog.Logger

	// Secrets is the namespaced sub-client for the KV secrets engine.
	Secrets *SecretsClient
	// Transit is the namespaced sub-client for the transit encryption engine.
	Transit *TransitClient
	// Tenants is the namespaced sub-client for tenant management.
	Tenants *TenantsClient
	// APIKeys is the namespaced sub-client for API key lifecycle management.
	APIKeys *APIKeysClient
	// Policies is the namespaced sub-client for policy management.
	Policies *PoliciesClient
	// Audit is the namespaced sub-client for querying audit events.
	Audit *AuditClient
	// Leases is the namespaced sub-client for lease lifecycle management.
	Leases *LeasesClient
}

// NewClient constructs a new [Client] from the provided [Config].
//
// Returns an error when cfg.Endpoint is empty.
func NewClient(cfg Config) (*Client, error) {
	if cfg.Endpoint == "" {
		return nil, fmt.Errorf("wslvault: endpoint must not be empty")
	}

	timeout := cfg.Timeout
	if timeout == 0 {
		timeout = 30 * time.Second
	}

	maxRetries := cfg.MaxRetries
	if maxRetries < 0 {
		maxRetries = 0
	}

	httpClient := cfg.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: timeout}
	}

	log := cfg.Logger
	if log == nil {
		// Discard all log output when no logger is provided.
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}

	c := &Client{
		endpoint:   strings.TrimRight(cfg.Endpoint, "/"),
		token:      cfg.Token,
		tenantID:   cfg.TenantID,
		timeout:    timeout,
		maxRetries: maxRetries,
		http:       httpClient,
		log:        log,
	}

	// Wire up namespaced sub-clients.
	c.Secrets = &SecretsClient{c: c}
	c.Transit = &TransitClient{c: c}
	c.Tenants = &TenantsClient{c: c}
	c.APIKeys = &APIKeysClient{c: c}
	c.Policies = &PoliciesClient{c: c}
	c.Audit = &AuditClient{c: c}
	c.Leases = &LeasesClient{c: c}

	return c, nil
}

// ---------------------------------------------------------------------------
// Auth helpers
// ---------------------------------------------------------------------------

// SetToken replaces the bearer token used for subsequent requests. This is
// useful after [LoginWithAPIKey] returns a fresh JWT.
func (c *Client) SetToken(token string) {
	c.token = token
}

// LoginWithAPIKey exchanges a raw API key (wslv_...) for a short-lived JWT
// and installs it on the client automatically so subsequent calls are
// authenticated.
//
// A key that requires MFA returns a [*VaultMFARequiredError]; finish the login
// with [Client.LoginWithMFA].
func (c *Client) LoginWithAPIKey(ctx context.Context, apiKey string) (*ApiKeyAuthResponse, error) {
	resp, err := c.APIKeys.Authenticate(ctx, apiKey)
	if err != nil {
		return nil, err
	}
	c.SetToken(resp.Token)
	return resp, nil
}

// LoginWithMFA completes a login that returned a [*VaultMFARequiredError]: it
// sends the error's Challenge with a code from the key's authenticator app (or
// a recovery code), and installs the returned JWT on the client.
//
// It is sent once, whatever MaxRetries says: the server spends the challenge on
// arrival, so a wrong code, or a 429 for a key locked out after repeated wrong
// codes, needs a fresh [Client.LoginWithAPIKey].
func (c *Client) LoginWithMFA(ctx context.Context, challenge, code string) (*ApiKeyAuthResponse, error) {
	body := map[string]string{"challenge": challenge, "code": code}
	var out ApiKeyAuthResponse
	if err := c.do(ctx, "POST", "/v1/auth/mfa/totp", requestOptions{body: body, expectBody: true, once: true}, &out); err != nil {
		return nil, err
	}
	c.SetToken(out.Token)
	return &out, nil
}

// ---------------------------------------------------------------------------
// Internal HTTP transport
// ---------------------------------------------------------------------------

// requestOptions holds optional parameters for an outbound request.
type requestOptions struct {
	// params is the query-string key-value map.
	params map[string]string
	// body is the value to JSON-encode as the request body. Nil means no body.
	body interface{}
	// expectBody controls whether the response body is decoded. When false
	// the body is discarded and do returns nil.
	expectBody bool
	// once sends the request a single time, whatever MaxRetries says.
	once bool
}

// do executes an HTTP request with automatic exponential-backoff retry.
//
// On success the response body is JSON-decoded into out (when opts.expectBody
// is true and out is non-nil). On failure one of the typed errors from
// errors.go is returned.
func (c *Client) do(ctx context.Context, method, path string, opts requestOptions, out interface{}) error {
	if !safePath(path) {
		return &VaultInvalidPathError{Path: path}
	}
	rawURL := c.endpoint + path
	if len(opts.params) > 0 {
		q := url.Values{}
		for k, v := range opts.params {
			q.Set(k, v)
		}
		rawURL = rawURL + "?" + q.Encode()
	}

	var bodyBytes []byte
	if opts.body != nil {
		var err error
		bodyBytes, err = json.Marshal(opts.body)
		if err != nil {
			return fmt.Errorf("wslvault: failed to marshal request body: %w", err)
		}
	}

	const (
		initialBackoff = 100 * time.Millisecond
		maxBackoff     = 10 * time.Second
	)

	// A request that is not safe to repeat is retried only when the server
	// cannot have applied it.
	idempotent := method == http.MethodGet || method == http.MethodDelete
	maxRetries := c.maxRetries
	if opts.once {
		maxRetries = 0
	}

	backoff := initialBackoff
	wait := backoff
	var lastErr error

	for attempt := 0; attempt <= maxRetries; attempt++ {
		if attempt > 0 {
			// Respect context cancellation during the backoff sleep.
			select {
			case <-ctx.Done():
				return &VaultConnectionError{
					Message: "context cancelled during retry backoff",
					Cause:   ctx.Err(),
				}
			case <-time.After(wait):
			}

			c.log.DebugContext(ctx, "retrying request",
				slog.String("method", method),
				slog.String("path", path),
				slog.Int("attempt", attempt+1),
				slog.Int("max_retries", maxRetries),
			)

			// Double the backoff, capped at maxBackoff.
			backoff = time.Duration(math.Min(float64(backoff*2), float64(maxBackoff)))
			wait = backoff
		}

		// Build a fresh request each attempt so the body reader is not
		// consumed a second time.
		var bodyReader io.Reader
		if len(bodyBytes) > 0 {
			bodyReader = bytes.NewReader(bodyBytes)
		}

		req, err := http.NewRequestWithContext(ctx, method, rawURL, bodyReader)
		if err != nil {
			return fmt.Errorf("wslvault: failed to build request: %w", err)
		}

		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json")
		if c.token != "" {
			req.Header.Set("Authorization", "Bearer "+c.token)
		}
		if c.tenantID != "" {
			req.Header.Set("X-Tenant-Id", c.tenantID)
		}

		resp, err := c.http.Do(req)
		if err != nil {
			lastErr = &VaultConnectionError{
				Message: "HTTP request failed",
				Cause:   err,
			}
			// A failure after the connection was made, a timeout included,
			// may come after the server applied the request.
			if idempotent || neverSent(err) {
				continue
			}
			return lastErr
		}

		// Ensure the body is always drained and closed to allow connection
		// reuse in the underlying transport.
		respBody, readErr := io.ReadAll(resp.Body)
		resp.Body.Close()
		if readErr != nil {
			lastErr = &VaultConnectionError{
				Message: "failed to read response body",
				Cause:   readErr,
			}
			if idempotent {
				continue
			}
			return lastErr
		}

		// --- Success path ---
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			if !opts.expectBody || resp.StatusCode == http.StatusNoContent {
				return nil
			}
			if out != nil {
				if jsonErr := json.Unmarshal(respBody, out); jsonErr != nil {
					return &VaultApiError{
						StatusCode: resp.StatusCode,
						Message:    fmt.Sprintf("failed to decode JSON response: %v", jsonErr),
					}
				}
			}
			return nil
		}

		// --- Error path ---
		bodyText := strings.TrimSpace(string(respBody))
		var apiErr error
		switch resp.StatusCode {
		case http.StatusUnauthorized:
			apiErr = &VaultAuthError{Message: bodyText}
		case http.StatusForbidden:
			apiErr = &VaultPermissionError{Message: bodyText}
		case http.StatusNotFound:
			apiErr = &VaultNotFoundError{Message: bodyText}
		case http.StatusConflict:
			apiErr = &VaultConflictError{Message: bodyText}
		default:
			apiErr = &VaultApiError{StatusCode: resp.StatusCode, Message: bodyText}
		}

		if attempt == maxRetries {
			return apiErr
		}
		if resp.StatusCode == http.StatusTooManyRequests {
			// Refused, not applied: safe to repeat whatever the method.
			if ra, ok := retryAfter(resp.Header.Get("Retry-After")); ok {
				if ra > maxBackoff {
					return apiErr
				}
				wait = ra
			}
		} else if !idempotent || !retryableStatuses[resp.StatusCode] {
			return apiErr
		}
		lastErr = apiErr
	}

	// All retries exhausted — return the most recent error.
	if lastErr != nil {
		return lastErr
	}
	return &VaultConnectionError{Message: "request failed after all retry attempts"}
}

// neverSent reports whether err came from dialling the server, so no byte of
// the request reached it.
func neverSent(err error) bool {
	var op *net.OpError
	return errors.As(err, &op) && op.Op == "dial"
}

// retryAfter parses a Retry-After header given in seconds.
// ponytail: the HTTP-date form is ignored (the backoff applies); no WSLVault
// service sends one.
func retryAfter(v string) (time.Duration, bool) {
	secs, err := strconv.Atoi(strings.TrimSpace(v))
	if errors.Is(err, strconv.ErrRange) && secs > 0 {
		err = nil // too large to hold: Atoi gave the largest int, above the cap
	}
	if err != nil || secs < 0 {
		return 0, false
	}
	return time.Duration(min(secs, 3600)) * time.Second, true // min: no overflow
}

// safePath reports whether a request path may be sent. The route templates
// never contain an empty, "." or ".." segment, so one here came from a
// caller's path or name. URL handling and proxies collapse dot segments, so
// "../destroy/x" would reach another route, and an empty name would address
// the collection route. A name's own "/" or "\" arrives encoded; its parts
// are checked too, in case a hop decodes them before cleaning the path.
func safePath(path string) bool {
	for i, seg := range strings.Split(path, "/") {
		if i == 0 {
			continue // before the leading "/"
		}
		raw, err := url.PathUnescape(seg)
		if seg == "" || err != nil {
			return false
		}
		for _, part := range strings.FieldsFunc(raw, func(r rune) bool { return r == '/' || r == '\\' }) {
			if part == "." || part == ".." {
				return false
			}
		}
	}
	return true
}

// escapePath percent-encodes each "/"-separated segment of a secret path.
// Leading and trailing slashes are dropped, as the server drops them.
func escapePath(p string) string {
	segs := strings.Split(strings.Trim(p, "/"), "/")
	for i, s := range segs {
		segs[i] = url.PathEscape(s)
	}
	return strings.Join(segs, "/")
}
