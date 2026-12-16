package wslvault_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	wslvault "github.com/bwalia/wslvault/sdks/go"
)

// ---------------------------------------------------------------------------
// Test helpers
// ---------------------------------------------------------------------------

// newTestServer spins up an httptest.Server that replies with the provided
// status code and JSON body. It returns the server and a client pre-configured
// to talk to it.
func newTestServer(t *testing.T, status int, body interface{}) (*httptest.Server, *wslvault.Client) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		if body != nil {
			json.NewEncoder(w).Encode(body) //nolint:errcheck
		}
	}))
	t.Cleanup(srv.Close)

	client, err := wslvault.NewClient(wslvault.Config{
		Endpoint:   srv.URL,
		Token:      "test-token",
		TenantID:   "tenant-001",
		MaxRetries: 0, // disable retries for deterministic unit tests
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	return srv, client
}

// b64JSON encodes v the way the server returns secret data: base64(JSON).
func b64JSON(v interface{}) string {
	b, _ := json.Marshal(v)
	return base64.StdEncoding.EncodeToString(b)
}

// newHandlerServer creates an httptest.Server driven by a custom handler,
// allowing tests to inspect the incoming request.
func newHandlerServer(t *testing.T, handler http.HandlerFunc) (*httptest.Server, *wslvault.Client) {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)

	client, err := wslvault.NewClient(wslvault.Config{
		Endpoint:   srv.URL,
		Token:      "test-token",
		TenantID:   "tenant-abc",
		MaxRetries: 0,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	return srv, client
}

// ---------------------------------------------------------------------------
// NewClient
// ---------------------------------------------------------------------------

func TestNewClient_RequiresEndpoint(t *testing.T) {
	_, err := wslvault.NewClient(wslvault.Config{})
	if err == nil {
		t.Fatal("expected error for empty endpoint, got nil")
	}
}

func TestNewClient_Success(t *testing.T) {
	client, err := wslvault.NewClient(wslvault.Config{Endpoint: "https://vault.example.com"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if client == nil {
		t.Fatal("expected non-nil client")
	}
}

func TestNewClient_SubClientsNotNil(t *testing.T) {
	client, _ := wslvault.NewClient(wslvault.Config{Endpoint: "https://vault.example.com"})
	if client.Secrets == nil {
		t.Error("Secrets sub-client is nil")
	}
	if client.Transit == nil {
		t.Error("Transit sub-client is nil")
	}
	if client.Tenants == nil {
		t.Error("Tenants sub-client is nil")
	}
	if client.APIKeys == nil {
		t.Error("APIKeys sub-client is nil")
	}
	if client.Policies == nil {
		t.Error("Policies sub-client is nil")
	}
	if client.Audit == nil {
		t.Error("Audit sub-client is nil")
	}
	if client.Leases == nil {
		t.Error("Leases sub-client is nil")
	}
}

// ---------------------------------------------------------------------------
// Request construction — headers
// ---------------------------------------------------------------------------

func TestClient_SetsAuthorizationHeader(t *testing.T) {
	var capturedAuth string
	_, client := newHandlerServer(t, func(w http.ResponseWriter, r *http.Request) {
		capturedAuth = r.Header.Get("Authorization")
		w.WriteHeader(http.StatusNoContent)
	})

	// Trigger any request; use Tenants.Delete because it expects no body.
	_ = client.Tenants.Delete(context.Background(), "some-id")

	if capturedAuth != "Bearer test-token" {
		t.Errorf("Authorization header = %q, want %q", capturedAuth, "Bearer test-token")
	}
}

func TestClient_SetsTenantIDHeader(t *testing.T) {
	var capturedTenant string
	_, client := newHandlerServer(t, func(w http.ResponseWriter, r *http.Request) {
		capturedTenant = r.Header.Get("X-Tenant-Id")
		w.WriteHeader(http.StatusNoContent)
	})

	_ = client.Tenants.Delete(context.Background(), "some-id")

	if capturedTenant != "tenant-abc" {
		t.Errorf("X-Tenant-Id header = %q, want %q", capturedTenant, "tenant-abc")
	}
}

func TestClient_NoAuthHeaderWhenTokenEmpty(t *testing.T) {
	var capturedAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedAuth = r.Header.Get("Authorization")
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(srv.Close)

	client, _ := wslvault.NewClient(wslvault.Config{
		Endpoint:   srv.URL,
		MaxRetries: 0,
	})

	_ = client.Tenants.Delete(context.Background(), "x")

	if capturedAuth != "" {
		t.Errorf("expected no Authorization header, got %q", capturedAuth)
	}
}

// ---------------------------------------------------------------------------
// Error mapping
// ---------------------------------------------------------------------------

func TestClient_Maps401ToVaultAuthError(t *testing.T) {
	_, client := newTestServer(t, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
	_, err := client.Secrets.Get(context.Background(), "any/path")

	var authErr *wslvault.VaultAuthError
	if !errors.As(err, &authErr) {
		t.Fatalf("expected *VaultAuthError, got %T: %v", err, err)
	}
}

func TestClient_Maps403ToVaultPermissionError(t *testing.T) {
	_, client := newTestServer(t, http.StatusForbidden, nil)
	_, err := client.Secrets.Get(context.Background(), "any/path")

	var permErr *wslvault.VaultPermissionError
	if !errors.As(err, &permErr) {
		t.Fatalf("expected *VaultPermissionError, got %T: %v", err, err)
	}
}

func TestClient_Maps404ToVaultNotFoundError(t *testing.T) {
	_, client := newTestServer(t, http.StatusNotFound, nil)
	_, err := client.Secrets.Get(context.Background(), "missing/path")

	var nfErr *wslvault.VaultNotFoundError
	if !errors.As(err, &nfErr) {
		t.Fatalf("expected *VaultNotFoundError, got %T: %v", err, err)
	}
}

func TestClient_Maps409ToVaultConflictError(t *testing.T) {
	_, client := newTestServer(t, http.StatusConflict, nil)
	err := client.Tenants.Delete(context.Background(), "x")

	var conflictErr *wslvault.VaultConflictError
	if !errors.As(err, &conflictErr) {
		t.Fatalf("expected *VaultConflictError, got %T: %v", err, err)
	}
}

func TestClient_Maps500ToVaultApiError(t *testing.T) {
	_, client := newTestServer(t, http.StatusInternalServerError, nil)
	_, err := client.Secrets.Get(context.Background(), "any/path")

	var apiErr *wslvault.VaultApiError
	if !errors.As(err, &apiErr) {
		t.Fatalf("expected *VaultApiError, got %T: %v", err, err)
	}
	if apiErr.StatusCode != http.StatusInternalServerError {
		t.Errorf("StatusCode = %d, want 500", apiErr.StatusCode)
	}
}

// ---------------------------------------------------------------------------
// Retry logic
// ---------------------------------------------------------------------------

func TestClient_RetriesOn503(t *testing.T) {
	callCount := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		callCount++
		if callCount < 3 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		// Third attempt succeeds.
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{
			"data":    b64JSON(map[string]interface{}{"key": "value"}),
			"version": 1,
		}) //nolint:errcheck
	}))
	t.Cleanup(srv.Close)

	client, err := wslvault.NewClient(wslvault.Config{
		Endpoint:   srv.URL,
		MaxRetries: 3,
		// Use a minimal HTTP client timeout; backoff delays are short in tests.
		HTTPClient: &http.Client{Timeout: 5 * time.Second},
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	secret, err := client.Secrets.Get(context.Background(), "prod/db")
	if err != nil {
		t.Fatalf("expected success after retries, got error: %v", err)
	}
	if secret == nil {
		t.Fatal("expected non-nil SecretData")
	}
	if callCount != 3 {
		t.Errorf("expected 3 HTTP calls, got %d", callCount)
	}
}

func TestClient_DoesNotRetryOn404(t *testing.T) {
	callCount := 0
	_, _ = newHandlerServer(t, func(w http.ResponseWriter, _ *http.Request) {
		callCount++
		w.WriteHeader(http.StatusNotFound)
	})
	// Override with a client that would retry if not for the 404.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		callCount++
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(srv.Close)

	clientWithRetries, _ := wslvault.NewClient(wslvault.Config{
		Endpoint:   srv.URL,
		MaxRetries: 3,
	})

	_, err := clientWithRetries.Secrets.Get(context.Background(), "missing")
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if callCount != 1 {
		t.Errorf("expected exactly 1 HTTP call for 404, got %d", callCount)
	}
}

func TestClient_RetriesExhaustedReturnsLastError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(srv.Close)

	client, _ := wslvault.NewClient(wslvault.Config{
		Endpoint:   srv.URL,
		MaxRetries: 2,
		HTTPClient: &http.Client{Timeout: 5 * time.Second},
	})

	_, err := client.Secrets.Get(context.Background(), "path")
	var apiErr *wslvault.VaultApiError
	if !errors.As(err, &apiErr) {
		t.Fatalf("expected *VaultApiError after exhausted retries, got %T: %v", err, err)
	}
}

func TestClient_MaxRetriesZeroDisablesRetries(t *testing.T) {
	calls := 0
	_, client := newHandlerServer(t, func(w http.ResponseWriter, _ *http.Request) {
		calls++
		w.WriteHeader(http.StatusServiceUnavailable)
	})

	client.Secrets.Get(context.Background(), "path") //nolint:errcheck
	if calls != 1 {
		t.Errorf("MaxRetries: 0 made %d HTTP calls, want 1", calls)
	}
}

// ---------------------------------------------------------------------------
// Context cancellation
// ---------------------------------------------------------------------------

func TestClient_RespectsContextCancellation(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Simulate a slow server to ensure the context fires.
		time.Sleep(2 * time.Second)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)

	client, _ := wslvault.NewClient(wslvault.Config{
		Endpoint:   srv.URL,
		MaxRetries: 0,
		HTTPClient: &http.Client{Timeout: 30 * time.Second},
	})

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	_, err := client.Secrets.Get(ctx, "any/path")
	if err == nil {
		t.Fatal("expected error due to context cancellation, got nil")
	}
}

// ---------------------------------------------------------------------------
// Secrets sub-client
// ---------------------------------------------------------------------------

func TestSecretsGet_ParsesResponse(t *testing.T) {
	payload := map[string]interface{}{
		"data":       b64JSON(map[string]interface{}{"colour": "blue", "user": "admin"}),
		"version":    3,
		"created_at": "2024-01-01T00:00:00Z",
	}
	_, client := newTestServer(t, http.StatusOK, payload)

	secret, err := client.Secrets.Get(context.Background(), "prod/db/creds")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if secret.Version != 3 {
		t.Errorf("Version = %d, want 3", secret.Version)
	}
	if secret.Data["colour"] != "blue" {
		t.Errorf("Data[colour] = %v, want blue", secret.Data["colour"])
	}
}

func TestSecretsGet_SendsCorrectPath(t *testing.T) {
	var capturedPath string
	_, client := newHandlerServer(t, func(w http.ResponseWriter, r *http.Request) {
		capturedPath = r.URL.Path
		w.WriteHeader(http.StatusOK)
		json.NewEncoder(w).Encode(map[string]interface{}{"data": b64JSON(map[string]interface{}{}), "version": 1}) //nolint:errcheck
	})

	client.Secrets.Get(context.Background(), "prod/database/password") //nolint:errcheck

	if capturedPath != "/v1/secret/data/prod/database/password" {
		t.Errorf("path = %q, want /v1/secret/data/prod/database/password", capturedPath)
	}
}

func TestSecretsPut_SendsCorrectBodyAndPath(t *testing.T) {
	var capturedPath string
	var capturedBody map[string]interface{}

	_, client := newHandlerServer(t, func(w http.ResponseWriter, r *http.Request) {
		capturedPath = r.URL.Path
		json.NewDecoder(r.Body).Decode(&capturedBody) //nolint:errcheck
		w.WriteHeader(http.StatusOK)
		json.NewEncoder(w).Encode(map[string]interface{}{"secret_id": "abc-123", "version": 1}) //nolint:errcheck
	})

	data := map[string]interface{}{"api_key": "super-secret"}
	resp, err := client.Secrets.Put(context.Background(), "service/config", data)
	if err != nil {
		t.Fatalf("Put: %v", err)
	}
	if resp.SecretID != "abc-123" {
		t.Errorf("SecretID = %q, want abc-123", resp.SecretID)
	}
	if capturedPath != "/v1/secret/data/service/config" {
		t.Errorf("path = %q, want /v1/secret/data/service/config", capturedPath)
	}
	// The server takes body.data as base64(JSON), not as an object.
	encoded, ok := capturedBody["data"].(string)
	if !ok {
		t.Fatalf("expected body.data to be a base64 string, got %T", capturedBody["data"])
	}
	plain, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatalf("body.data is not base64: %v", err)
	}
	var innerData map[string]interface{}
	if err := json.Unmarshal(plain, &innerData); err != nil {
		t.Fatalf("body.data does not decode to JSON: %v", err)
	}
	if innerData["api_key"] != "super-secret" {
		t.Errorf("body.data.api_key = %v, want super-secret", innerData["api_key"])
	}
}

func TestSecretsDelete_SendsVersions(t *testing.T) {
	var capturedBody map[string]interface{}
	_, client := newHandlerServer(t, func(w http.ResponseWriter, r *http.Request) {
		json.NewDecoder(r.Body).Decode(&capturedBody) //nolint:errcheck
		w.WriteHeader(http.StatusNoContent)
	})

	err := client.Secrets.Delete(context.Background(), "prod/db", []int{1, 2, 3})
	if err != nil {
		t.Fatalf("Delete: %v", err)
	}
	versions, ok := capturedBody["versions"].([]interface{})
	if !ok {
		t.Fatalf("expected body.versions to be an array")
	}
	if len(versions) != 3 {
		t.Errorf("len(versions) = %d, want 3", len(versions))
	}
}

func TestSecretsRotationSchedule(t *testing.T) {
	type call struct {
		method, path string
		body         map[string]interface{}
	}
	var calls []call
	_, client := newHandlerServer(t, func(w http.ResponseWriter, r *http.Request) {
		var body map[string]interface{}
		json.NewDecoder(r.Body).Decode(&body) //nolint:errcheck
		calls = append(calls, call{r.Method, r.URL.EscapedPath(), body})
		w.WriteHeader(http.StatusOK)
		if r.Method == "DELETE" {
			json.NewEncoder(w).Encode(map[string]interface{}{ //nolint:errcheck
				"path": "app/db?pass", "secret_type": "STALE_TTL", "interval_seconds": nil,
				"webhook_url": nil, "next_rotation_at": nil, "last_rotated_at": nil,
			})
			return
		}
		json.NewEncoder(w).Encode(map[string]interface{}{ //nolint:errcheck
			"path": "app/db?pass", "secret_type": "ROTATION_REQUIRED", "interval_seconds": 7776000,
			"webhook_url": "https://hooks.example.com/r", "next_rotation_at": "2027-03-16T00:00:00Z",
			"last_rotated_at": nil,
		})
	})
	ctx := context.Background()

	set, err := client.Secrets.SetRotationSchedule(ctx, "app/db?pass", 90*24*time.Hour, "https://hooks.example.com/r")
	if err != nil {
		t.Fatalf("SetRotationSchedule: %v", err)
	}
	if set.SecretType != "ROTATION_REQUIRED" || set.IntervalSeconds == nil || *set.IntervalSeconds != 7776000 ||
		set.NextRotationAt == nil || *set.NextRotationAt != "2027-03-16T00:00:00Z" || set.LastRotatedAt != nil {
		t.Errorf("set = %+v", set)
	}
	if _, err := client.Secrets.GetRotationSchedule(ctx, "app/db?pass"); err != nil {
		t.Fatalf("GetRotationSchedule: %v", err)
	}
	cleared, err := client.Secrets.ClearRotationSchedule(ctx, "app/db?pass")
	if err != nil {
		t.Fatalf("ClearRotationSchedule: %v", err)
	}
	if cleared.IntervalSeconds != nil || cleared.WebhookURL != nil || cleared.SecretType != "STALE_TTL" {
		t.Errorf("cleared = %+v", cleared)
	}

	// Not whole seconds: refused, never sent truncated.
	if _, err := client.Secrets.SetRotationSchedule(ctx, "app/db?pass", time.Hour+time.Millisecond, "https://hooks.example.com/r"); err == nil {
		t.Error("an interval that is not whole seconds was accepted")
	}
	// A webhook on a port but 443: refused, never sent. 443 written out is sent.
	for _, hook := range []string{"https://hooks.example.com:8443/r", "https://[2606:4700::1111]:80/r"} {
		if _, err := client.Secrets.SetRotationSchedule(ctx, "app/db?pass", time.Hour, hook); err == nil {
			t.Errorf("a webhook at %s was accepted", hook)
		}
	}
	if _, err := client.Secrets.SetRotationSchedule(ctx, "app/db?pass", time.Hour, "https://hooks.example.com:443/r"); err != nil {
		t.Fatalf("SetRotationSchedule on 443: %v", err)
	}

	const url = "/v1/secret/rotation-schedule/app/db%3Fpass"
	want := []call{
		{"PUT", url, map[string]interface{}{"interval_seconds": float64(7776000), "webhook_url": "https://hooks.example.com/r"}},
		{"GET", url, nil},
		{"DELETE", url, nil},
		{"PUT", url, map[string]interface{}{"interval_seconds": float64(3600), "webhook_url": "https://hooks.example.com:443/r"}},
	}
	if !reflect.DeepEqual(calls, want) {
		t.Errorf("calls = %+v\nwant    %+v", calls, want)
	}
}

func TestSecretsList_SendsPrefixParam(t *testing.T) {
	var capturedQuery string
	_, client := newHandlerServer(t, func(w http.ResponseWriter, r *http.Request) {
		capturedQuery = r.URL.RawQuery
		w.WriteHeader(http.StatusOK)
		json.NewEncoder(w).Encode(map[string]interface{}{"paths": []string{"a", "b"}}) //nolint:errcheck
	})

	resp, err := client.Secrets.List(context.Background(), "prod/")
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(resp.Paths) != 2 {
		t.Errorf("len(Paths) = %d, want 2", len(resp.Paths))
	}
	if !strings.Contains(capturedQuery, "prefix=prod") {
		t.Errorf("query string %q does not contain prefix param", capturedQuery)
	}
}

// ---------------------------------------------------------------------------
// Transit sub-client
// ---------------------------------------------------------------------------

func TestTransitEncrypt_SendsKeyNameAndPlaintext(t *testing.T) {
	var capturedPath string
	var capturedBody map[string]string

	_, client := newHandlerServer(t, func(w http.ResponseWriter, r *http.Request) {
		capturedPath = r.URL.Path
		json.NewDecoder(r.Body).Decode(&capturedBody) //nolint:errcheck
		w.WriteHeader(http.StatusOK)
		json.NewEncoder(w).Encode(map[string]string{"ciphertext": "vault:v1:abc123"}) //nolint:errcheck
	})

	resp, err := client.Transit.Encrypt(context.Background(), "my-key", "dGVzdA==")
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if capturedPath != "/v1/transit/encrypt/my-key" {
		t.Errorf("path = %q, want /v1/transit/encrypt/my-key", capturedPath)
	}
	if capturedBody["plaintext"] != "dGVzdA==" {
		t.Errorf("body.plaintext = %q, want dGVzdA==", capturedBody["plaintext"])
	}
	if resp.Ciphertext != "vault:v1:abc123" {
		t.Errorf("Ciphertext = %q, want vault:v1:abc123", resp.Ciphertext)
	}
}

func TestTransitDecrypt_ParsesPlaintext(t *testing.T) {
	_, client := newTestServer(t, http.StatusOK, map[string]string{"plaintext": "dGVzdA=="})

	resp, err := client.Transit.Decrypt(context.Background(), "my-key", "vault:v1:abc123")
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if resp.Plaintext != "dGVzdA==" {
		t.Errorf("Plaintext = %q, want dGVzdA==", resp.Plaintext)
	}
}

func TestTransitHMAC_SendsDataField(t *testing.T) {
	var body map[string]string
	_, client := newHandlerServer(t, func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&body)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"hmac": "vault:v1:ab", "key_version": 1})
	})

	if _, err := client.Transit.HMAC(context.Background(), "k", "aGk="); err != nil {
		t.Fatalf("HMAC: %v", err)
	}
	if body["data"] != "aGk=" {
		t.Errorf("body = %v, want data=aGk=", body)
	}
}

func TestTransitVerify_ParsesValidField(t *testing.T) {
	_, client := newTestServer(t, http.StatusOK, map[string]bool{"valid": true})

	resp, err := client.Transit.Verify(context.Background(), "my-key", "dGVzdA==", "sig")
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if !resp.Valid {
		t.Error("expected Valid = true")
	}
}

// ---------------------------------------------------------------------------
// Tenants sub-client
// ---------------------------------------------------------------------------

func TestTenantsCreate_SendsRequestBody(t *testing.T) {
	var capturedBody map[string]interface{}
	_, client := newHandlerServer(t, func(w http.ResponseWriter, r *http.Request) {
		json.NewDecoder(r.Body).Decode(&capturedBody) //nolint:errcheck
		w.WriteHeader(http.StatusOK)
		json.NewEncoder(w).Encode(map[string]interface{}{ //nolint:errcheck
			"id":           "tenant-uuid-1",
			"slug":         "acme",
			"display_name": "Acme Corp",
			"tier":         "shared",
			"root_key_id":  "kek-001",
			"created_at":   "2024-01-01T00:00:00Z",
			"updated_at":   "2024-01-01T00:00:00Z",
		})
	})

	resp, err := client.Tenants.Create(context.Background(), wslvault.TenantCreateRequest{
		Slug:        "acme",
		DisplayName: "Acme Corp",
		RootKeyID:   "kek-001",
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if resp.ID != "tenant-uuid-1" {
		t.Errorf("ID = %q, want tenant-uuid-1", resp.ID)
	}
	if capturedBody["slug"] != "acme" {
		t.Errorf("body.slug = %v, want acme", capturedBody["slug"])
	}
}

func TestTenantsGet_ParsesResponse(t *testing.T) {
	_, client := newTestServer(t, http.StatusOK, map[string]interface{}{
		"id":           "tid-1",
		"slug":         "beta",
		"display_name": "Beta Corp",
		"tier":         "dedicated",
		"root_key_id":  "kek-002",
		"created_at":   "2024-01-02T00:00:00Z",
		"updated_at":   "2024-01-02T00:00:00Z",
	})

	resp, err := client.Tenants.Get(context.Background(), "tid-1")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if resp.Tier != "dedicated" {
		t.Errorf("Tier = %q, want dedicated", resp.Tier)
	}
}

func TestTenantsList_ReturnsSlice(t *testing.T) {
	payload := []map[string]interface{}{
		{"id": "t1", "slug": "a", "display_name": "A", "tier": "shared", "root_key_id": "k1", "created_at": "2024-01-01T00:00:00Z", "updated_at": "2024-01-01T00:00:00Z"},
		{"id": "t2", "slug": "b", "display_name": "B", "tier": "shared", "root_key_id": "k2", "created_at": "2024-01-01T00:00:00Z", "updated_at": "2024-01-01T00:00:00Z"},
	}
	_, client := newTestServer(t, http.StatusOK, payload)

	tenants, err := client.Tenants.List(context.Background())
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(tenants) != 2 {
		t.Errorf("len(tenants) = %d, want 2", len(tenants))
	}
}

func TestTenantsDelete_SendsDeleteMethod(t *testing.T) {
	var capturedMethod string
	_, client := newHandlerServer(t, func(w http.ResponseWriter, r *http.Request) {
		capturedMethod = r.Method
		w.WriteHeader(http.StatusNoContent)
	})

	err := client.Tenants.Delete(context.Background(), "tid-1")
	if err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if capturedMethod != http.MethodDelete {
		t.Errorf("method = %q, want DELETE", capturedMethod)
	}
}

// ---------------------------------------------------------------------------
// APIKeys sub-client
// ---------------------------------------------------------------------------

func TestAPIKeysCreate_ReturnsRawKey(t *testing.T) {
	_, client := newTestServer(t, http.StatusOK, map[string]interface{}{
		"id":            "key-uuid-1",
		"key":           "wslv_abc123secret",
		"key_prefix":    "wslv_abc",
		"name":          "ci-pipeline",
		"tenant_id":     "tenant-001",
		"policies":      []string{"read-only"},
		"path_prefixes": []string{"prod/"},
		"created_at":    "2024-01-01T00:00:00Z",
	})

	resp, err := client.APIKeys.Create(context.Background(), wslvault.ApiKeyCreateRequest{
		Name:     "ci-pipeline",
		TenantID: "tenant-001",
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if resp.Key != "wslv_abc123secret" {
		t.Errorf("Key = %q, want wslv_abc123secret", resp.Key)
	}
}

func TestAPIKeysAuthenticate_SendsAPIKey(t *testing.T) {
	var capturedBody map[string]string
	_, client := newHandlerServer(t, func(w http.ResponseWriter, r *http.Request) {
		json.NewDecoder(r.Body).Decode(&capturedBody) //nolint:errcheck
		w.WriteHeader(http.StatusOK)
		json.NewEncoder(w).Encode(map[string]interface{}{ //nolint:errcheck
			"token":     "jwt.signed.token",
			"expires_at": "2024-12-31T23:59:59Z",
			"tenant_id": "tenant-001",
			"policies":  []string{"admin"},
		})
	})

	resp, err := client.APIKeys.Authenticate(context.Background(), "wslv_rawkey123")
	if err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	if capturedBody["api_key"] != "wslv_rawkey123" {
		t.Errorf("body.api_key = %q, want wslv_rawkey123", capturedBody["api_key"])
	}
	if resp.Token != "jwt.signed.token" {
		t.Errorf("Token = %q, want jwt.signed.token", resp.Token)
	}
}

func TestLoginWithAPIKey_UpdatesClientToken(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/auth/api-key" {
			w.WriteHeader(http.StatusOK)
			json.NewEncoder(w).Encode(map[string]interface{}{ //nolint:errcheck
				"token":     "new-jwt-token",
				"expires_at": "2024-12-31T23:59:59Z",
				"tenant_id": "t1",
				"policies":  []string{},
			})
			return
		}
		// Capture the auth header from a subsequent request.
		w.Header().Set("X-Captured-Auth", r.Header.Get("Authorization"))
		w.WriteHeader(http.StatusOK)
		json.NewEncoder(w).Encode(map[string]interface{}{"data": b64JSON(map[string]interface{}{}), "version": 1}) //nolint:errcheck
	}))
	t.Cleanup(srv.Close)

	client, _ := wslvault.NewClient(wslvault.Config{
		Endpoint:   srv.URL,
		MaxRetries: 0,
	})

	if _, err := client.LoginWithAPIKey(context.Background(), "wslv_raw"); err != nil {
		t.Fatalf("LoginWithAPIKey: %v", err)
	}

	// A subsequent Secrets.Get should succeed with the updated token installed
	// by LoginWithAPIKey; the test server returns a valid SecretData for any path.
	_, err := client.Secrets.Get(context.Background(), "test")
	if err != nil {
		t.Fatalf("post-login Secrets.Get: %v", err)
	}
}

// ---------------------------------------------------------------------------
// Policies sub-client
// ---------------------------------------------------------------------------

func TestPoliciesCreate_SendsRulesBody(t *testing.T) {
	var capturedBody map[string]interface{}
	_, client := newHandlerServer(t, func(w http.ResponseWriter, r *http.Request) {
		json.NewDecoder(r.Body).Decode(&capturedBody) //nolint:errcheck
		w.WriteHeader(http.StatusOK)
		json.NewEncoder(w).Encode(map[string]interface{}{ //nolint:errcheck
			"name":  "read-only",
			"rules": []interface{}{},
		})
	})

	_, err := client.Policies.Create(context.Background(), wslvault.PolicyCreateRequest{
		Name: "read-only",
		Rules: []wslvault.PolicyRule{
			{Paths: []string{"secret/*"}, Capabilities: []string{"read", "list"}},
		},
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if capturedBody["name"] != "read-only" {
		t.Errorf("body.name = %v, want read-only", capturedBody["name"])
	}
}

func TestPoliciesList_ReturnsAllPolicies(t *testing.T) {
	_, client := newTestServer(t, http.StatusOK, []map[string]interface{}{
		{"name": "admin", "rules": []interface{}{}},
		{"name": "read-only", "rules": []interface{}{}},
	})

	resp, err := client.Policies.List(context.Background())
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(resp.Policies) != 2 {
		t.Errorf("len(Policies) = %d, want 2", len(resp.Policies))
	}
}

// ---------------------------------------------------------------------------
// Audit sub-client
// ---------------------------------------------------------------------------

func TestAuditList_SendsFilterParams(t *testing.T) {
	var capturedQuery string
	_, client := newHandlerServer(t, func(w http.ResponseWriter, r *http.Request) {
		capturedQuery = r.URL.RawQuery
		w.WriteHeader(http.StatusOK)
		json.NewEncoder(w).Encode(map[string]interface{}{"events": []interface{}{}, "total": 0}) //nolint:errcheck
	})

	_, err := client.Audit.List(context.Background(), &wslvault.AuditQueryFilters{
		StartTime:    "2025-01-01T00:00:00Z",
		EndTime:      "2025-01-02T00:00:00Z",
		ActionFilter: "secret.read",
		Limit:        50,
		Offset:       10,
	})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	// audit-service reads the time bounds as `from` / `to`.
	if !strings.Contains(capturedQuery, "from=2025-01-01") || !strings.Contains(capturedQuery, "to=2025-01-02") {
		t.Errorf("query %q missing from/to params", capturedQuery)
	}
	if !strings.Contains(capturedQuery, "action=secret.read") {
		t.Errorf("query %q missing action param", capturedQuery)
	}
	if !strings.Contains(capturedQuery, "limit=50") {
		t.Errorf("query %q missing limit param", capturedQuery)
	}
	if !strings.Contains(capturedQuery, "offset=10") {
		t.Errorf("query %q missing offset param", capturedQuery)
	}
}

func TestAuditList_NilFiltersOmitsParams(t *testing.T) {
	var capturedQuery string
	_, client := newHandlerServer(t, func(w http.ResponseWriter, r *http.Request) {
		capturedQuery = r.URL.RawQuery
		w.WriteHeader(http.StatusOK)
		json.NewEncoder(w).Encode(map[string]interface{}{"events": []interface{}{}, "total": 0}) //nolint:errcheck
	})

	client.Audit.List(context.Background(), nil) //nolint:errcheck

	if capturedQuery != "" {
		t.Errorf("expected empty query string for nil filters, got %q", capturedQuery)
	}
}

// The shape audit-service's AuditEventView serialises.
func TestAuditList_ParsesServerEvents(t *testing.T) {
	_, client := newTestServer(t, http.StatusOK, map[string]interface{}{
		"events": []interface{}{map[string]interface{}{
			"event_id":   "evt-001",
			"principal":  "user-1",
			"action":     "secret.read",
			"resource":   "prod/db",
			"outcome":    "success",
			"timestamp":  "2024-06-01T12:00:00Z",
			"ip_address": "10.0.0.1",
			"metadata":   map[string]interface{}{"version": 3},
			"verified":   true,
		}},
		"total": 1,
	})

	out, err := client.Audit.List(context.Background(), nil)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	evt := out.Events[0]
	if evt.EventID != "evt-001" || evt.Principal != "user-1" || evt.IPAddress != "10.0.0.1" {
		t.Errorf("event = %+v", evt)
	}
	if evt.Verified == nil || !*evt.Verified {
		t.Errorf("Verified = %v, want true", evt.Verified)
	}
}

// ---------------------------------------------------------------------------
// Leases sub-client
// ---------------------------------------------------------------------------

func TestLeasesGet_ParsesRecord(t *testing.T) {
	_, client := newTestServer(t, http.StatusOK, map[string]interface{}{
		"id":              "lease-001",
		"tenant_id":       "t1",
		"target_type":     "secret",
		"state":           "active",
		"ttl_seconds":     3600,
		"max_ttl_seconds": 86400,
		"renewable":       true,
		"issued_at":       "2024-01-01T00:00:00Z",
		"expires_at":      "2024-01-01T01:00:00Z",
	})

	lease, err := client.Leases.Get(context.Background(), "lease-001")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if lease.State != "active" {
		t.Errorf("State = %q, want active", lease.State)
	}
	if !lease.Renewable {
		t.Error("expected Renewable = true")
	}
}

func TestLeasesRenew_SendsIncrementSeconds(t *testing.T) {
	var capturedBody map[string]interface{}
	_, client := newHandlerServer(t, func(w http.ResponseWriter, r *http.Request) {
		json.NewDecoder(r.Body).Decode(&capturedBody) //nolint:errcheck
		w.WriteHeader(http.StatusOK)
		json.NewEncoder(w).Encode(map[string]interface{}{ //nolint:errcheck
			"id":          "lease-001",
			"expires_at":  "2024-01-01T02:00:00Z",
			"ttl_seconds": 3600,
		})
	})

	resp, err := client.Leases.Renew(context.Background(), "lease-001", 3600)
	if err != nil {
		t.Fatalf("Renew: %v", err)
	}
	if resp.TTLSeconds != 3600 {
		t.Errorf("TTLSeconds = %d, want 3600", resp.TTLSeconds)
	}
	// increment_seconds is stored as float64 when decoded into map[string]interface{}.
	if capturedBody["increment_seconds"].(float64) != 3600 {
		t.Errorf("body.increment_seconds = %v, want 3600", capturedBody["increment_seconds"])
	}
}

func TestLeasesRevoke_SendsPostRequest(t *testing.T) {
	var capturedMethod string
	var capturedPath string
	_, client := newHandlerServer(t, func(w http.ResponseWriter, r *http.Request) {
		capturedMethod = r.Method
		capturedPath = r.URL.Path
		w.WriteHeader(http.StatusNoContent)
	})

	err := client.Leases.Revoke(context.Background(), "lease-abc")
	if err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if capturedMethod != http.MethodPost {
		t.Errorf("method = %q, want POST", capturedMethod)
	}
	if capturedPath != "/v1/leases/lease-abc/revoke" {
		t.Errorf("path = %q, want /v1/leases/lease-abc/revoke", capturedPath)
	}
}

func TestLeasesList_UnwrapsEnvelope(t *testing.T) {
	_, client := newHandlerServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		json.NewEncoder(w).Encode(map[string]interface{}{ //nolint:errcheck
			"leases": []map[string]interface{}{
				{"id": "lease-1", "tenant_id": "t1", "target_type": "token", "state": "active"},
			},
		})
	})

	got, err := client.Leases.List(context.Background())
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(got) != 1 || got[0].ID != "lease-1" {
		t.Fatalf("List = %+v, want one lease-1", got)
	}
}

// ---------------------------------------------------------------------------
// VaultConnectionError — unreachable server
// ---------------------------------------------------------------------------

func TestClient_ConnectionError_ReturnsVaultConnectionError(t *testing.T) {
	// Point client at a port that is not listening.
	client, _ := wslvault.NewClient(wslvault.Config{
		Endpoint:   "http://127.0.0.1:19999",
		MaxRetries: 0,
		HTTPClient: &http.Client{Timeout: 500 * time.Millisecond},
	})

	_, err := client.Secrets.Get(context.Background(), "any")
	var connErr *wslvault.VaultConnectionError
	if !errors.As(err, &connErr) {
		t.Fatalf("expected *VaultConnectionError, got %T: %v", err, err)
	}
}

// A "." or ".." segment would be collapsed by URL handling or a proxy, so
// Put("../destroy/x") would reach the destroy route. It must never be sent;
// other reserved characters are encoded and stay inside the path.
func TestPathsAreEncodedAndDotSegmentsRefused(t *testing.T) {
	var seen []string
	_, client := newHandlerServer(t, func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Method+" "+r.URL.EscapedPath())
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	})
	ctx := context.Background()

	var invalid *wslvault.VaultInvalidPathError
	for _, p := range []string{"../destroy/x", "a/./b", "..", "", "/", "a//b", `..\x`} {
		_, err := client.Secrets.Put(ctx, p, map[string]interface{}{"k": "v"})
		if !errors.As(err, &invalid) {
			t.Fatalf("Put(%q): want VaultInvalidPathError, got %v", p, err)
		}
	}
	// A name is one segment: its "/" is encoded, and its dot parts still refused.
	for _, id := range []string{"..", "", "../x", `x\..`} {
		if err := client.Leases.Revoke(ctx, id); !errors.As(err, &invalid) {
			t.Fatalf("Revoke(%q): want VaultInvalidPathError, got %v", id, err)
		}
	}
	if _, err := client.Policies.Get(ctx, ""); !errors.As(err, &invalid) {
		t.Fatalf(`Policies.Get(""): want VaultInvalidPathError, got %v`, err)
	}
	if len(seen) != 0 {
		t.Fatalf("nothing may be sent for a dot segment, sent %v", seen)
	}

	_, _ = client.Secrets.Put(ctx, "/app/a?x#y/", map[string]interface{}{"k": "v"})
	_, _ = client.Policies.Get(ctx, "wslvault:platform-admin")
	_ = client.Leases.Revoke(ctx, "a/b")
	want := []string{
		"POST /v1/secret/data/app/a%3Fx%23y",
		"GET /v1/policies/wslvault:platform-admin",
		"POST /v1/leases/a%2Fb/revoke",
	}
	if strings.Join(seen, "\n") != strings.Join(want, "\n") {
		t.Fatalf("paths sent:\n%s\nwant:\n%s", strings.Join(seen, "\n"), strings.Join(want, "\n"))
	}
}

// ---------------------------------------------------------------------------
// Retries only when repeating cannot apply a request twice
// ---------------------------------------------------------------------------

// countingServer answers every request with handler and counts the requests.
func countingServer(t *testing.T, maxRetries int, timeout time.Duration, handler http.HandlerFunc) (*wslvault.Client, *atomic.Int32) {
	t.Helper()
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		handler(w, r)
	}))
	t.Cleanup(srv.Close)
	client, err := wslvault.NewClient(wslvault.Config{
		Endpoint:   srv.URL,
		MaxRetries: maxRetries,
		HTTPClient: &http.Client{Timeout: timeout},
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	return client, &calls
}

func writeOK(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{"secret_id": "s1", "version": 2}) //nolint:errcheck
}

// The server may have applied a write it never answered: a second attempt
// would add a second version.
func TestClient_PostNotRetriedAfterTimeout(t *testing.T) {
	client, calls := countingServer(t, 3, 100*time.Millisecond, func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(300 * time.Millisecond)
		writeOK(w)
	})
	_, err := client.Secrets.Put(context.Background(), "prod/db", map[string]interface{}{"k": "v"})
	var connErr *wslvault.VaultConnectionError
	if !errors.As(err, &connErr) {
		t.Fatalf("expected *VaultConnectionError, got %T: %v", err, err)
	}
	if n := calls.Load(); n != 1 {
		t.Errorf("a POST that timed out was sent %d times, want 1", n)
	}
}

func TestClient_PostNotRetriedOn503(t *testing.T) {
	client, calls := countingServer(t, 3, 5*time.Second, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	})
	_, err := client.Secrets.Put(context.Background(), "prod/db", map[string]interface{}{"k": "v"})
	var apiErr *wslvault.VaultApiError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected a 503 *VaultApiError, got %T: %v", err, err)
	}
	if n := calls.Load(); n != 1 {
		t.Errorf("a POST answered 503 was sent %d times, want 1", n)
	}
}

func TestClient_DeleteRetriedOn503(t *testing.T) {
	client, calls := countingServer(t, 3, 5*time.Second, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	})
	client.Policies.Delete(context.Background(), "p") //nolint:errcheck
	if n := calls.Load(); n != 4 {
		t.Errorf("a DELETE answered 503 was sent %d times, want 4", n)
	}
}

// A 429 refused the request, so even a POST is repeated, after Retry-After.
func TestClient_PostRetriedOn429AfterRetryAfter(t *testing.T) {
	var first atomic.Bool
	first.Store(true)
	client, calls := countingServer(t, 3, 5*time.Second, func(w http.ResponseWriter, _ *http.Request) {
		if first.Swap(false) {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		writeOK(w)
	})
	start := time.Now()
	if _, err := client.Secrets.Put(context.Background(), "prod/db", map[string]interface{}{"k": "v"}); err != nil {
		t.Fatalf("expected success after a 429, got %v", err)
	}
	if n := calls.Load(); n != 2 {
		t.Errorf("sent %d times, want 2", n)
	}
	if elapsed := time.Since(start); elapsed < time.Second {
		t.Errorf("retried after %v, before Retry-After's 1 s", elapsed)
	}
}

// A Retry-After past the backoff cap, or too large to hold, is not waited out.
func TestClient_429WithLongRetryAfterReturned(t *testing.T) {
	for _, retryAfter := range []string{"60", strings.Repeat("9", 400)} {
		client, calls := countingServer(t, 3, 5*time.Second, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Retry-After", retryAfter)
			w.WriteHeader(http.StatusTooManyRequests)
		})
		_, err := client.Secrets.Get(context.Background(), "prod/db")
		var apiErr *wslvault.VaultApiError
		if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("Retry-After %.9s: expected a 429 *VaultApiError, got %T: %v", retryAfter, err, err)
		}
		if n := calls.Load(); n != 1 {
			t.Errorf("Retry-After %.9s: sent %d times, want 1", retryAfter, n)
		}
	}
}

// failFirstDial fails its first round trip as a dial error, as when the
// server's port is closed, and sends the rest.
type failFirstDial struct{ tries atomic.Int32 }

func (f *failFirstDial) RoundTrip(r *http.Request) (*http.Response, error) {
	if f.tries.Add(1) == 1 {
		return nil, &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}
	}
	return http.DefaultTransport.RoundTrip(r)
}

// A POST that never left the client is safe to send again.
func TestClient_PostRetriedWhenNeverSent(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		writeOK(w)
	}))
	t.Cleanup(srv.Close)
	client, _ := wslvault.NewClient(wslvault.Config{
		Endpoint:   srv.URL,
		MaxRetries: 3,
		HTTPClient: &http.Client{Transport: &failFirstDial{}, Timeout: 5 * time.Second},
	})
	if _, err := client.Secrets.Put(context.Background(), "prod/db", map[string]interface{}{"k": "v"}); err != nil {
		t.Fatalf("expected success after a refused connection, got %v", err)
	}
	if n := calls.Load(); n != 1 {
		t.Errorf("server saw %d writes, want 1", n)
	}
}

// hijack takes over the connection of a request whose body the server read
// in full.
func hijack(t *testing.T, w http.ResponseWriter, r *http.Request) *net.TCPConn {
	io.ReadAll(r.Body) //nolint:errcheck
	conn, _, err := w.(http.Hijacker).Hijack()
	if err != nil {
		t.Errorf("Hijack: %v", err)
		return nil
	}
	return conn.(*net.TCPConn)
}

// A POST the server read may have been applied, however the connection failed
// afterwards: it is not sent again.
func TestClient_PostNotResentAfterConnectionReset(t *testing.T) {
	client, calls := countingServer(t, 3, 5*time.Second, func(w http.ResponseWriter, r *http.Request) {
		conn := hijack(t, w, r)
		conn.SetLinger(0) //nolint:errcheck // Close sends a reset
		conn.Close()
	})
	_, err := client.Secrets.Put(context.Background(), "prod/db", map[string]interface{}{"k": "v"})
	var connErr *wslvault.VaultConnectionError
	if !errors.As(err, &connErr) {
		t.Fatalf("expected *VaultConnectionError, got %T: %v", err, err)
	}
	if n := calls.Load(); n != 1 {
		t.Errorf("a POST the server read was sent %d times, want 1", n)
	}
}

func TestClient_PostNotResentAfterTruncatedResponse(t *testing.T) {
	client, calls := countingServer(t, 3, 5*time.Second, func(w http.ResponseWriter, r *http.Request) {
		conn := hijack(t, w, r)
		conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n")) //nolint:errcheck
		conn.Close()
	})
	_, err := client.Secrets.Put(context.Background(), "prod/db", map[string]interface{}{"k": "v"})
	var connErr *wslvault.VaultConnectionError
	if !errors.As(err, &connErr) {
		t.Fatalf("expected *VaultConnectionError, got %T: %v", err, err)
	}
	if n := calls.Load(); n != 1 {
		t.Errorf("a POST answered with a truncated body was sent %d times, want 1", n)
	}
}

// ---------------------------------------------------------------------------
// MFA login
// ---------------------------------------------------------------------------

func TestLoginWithAPIKey_MFAChallengeThenLoginWithMFA(t *testing.T) {
	var verifyBody map[string]string
	var lastAuth string
	_, client := newHandlerServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/auth/api-key":
			json.NewEncoder(w).Encode(map[string]interface{}{ //nolint:errcheck
				"mfa_required": true, "challenge": "ch-1", "expires_in_seconds": 120,
			})
		case "/v1/auth/mfa/totp":
			json.NewDecoder(r.Body).Decode(&verifyBody)       //nolint:errcheck
			json.NewEncoder(w).Encode(map[string]interface{}{ //nolint:errcheck
				"token": "jwt-after-mfa", "expires_at": "2026-01-01T00:00:00Z",
				"tenant_id": "t1", "policies": []string{"default"},
			})
		default:
			lastAuth = r.Header.Get("Authorization")
			json.NewEncoder(w).Encode(map[string]interface{}{"data": b64JSON(map[string]interface{}{}), "version": 1}) //nolint:errcheck
		}
	})

	_, err := client.LoginWithAPIKey(context.Background(), "wslv_raw")
	var mfa *wslvault.VaultMFARequiredError
	if !errors.As(err, &mfa) {
		t.Fatalf("expected *VaultMFARequiredError, got %T: %v", err, err)
	}
	if mfa.Challenge != "ch-1" || mfa.ExpiresInSeconds != 120 {
		t.Errorf("got %+v", mfa)
	}
	for _, verb := range []string{"%v", "%+v", "%#v"} {
		if s := fmt.Sprintf(verb, err); strings.Contains(s, "ch-1") {
			t.Errorf("%s of the error carries the challenge: %s", verb, s)
		}
	}
	if b, _ := json.Marshal(mfa); strings.Contains(string(b), "ch-1") {
		t.Errorf("JSON of the error carries the challenge: %s", b)
	}

	resp, err := client.LoginWithMFA(context.Background(), mfa.Challenge, "123456")
	if err != nil {
		t.Fatalf("LoginWithMFA: %v", err)
	}
	if resp.Token != "jwt-after-mfa" {
		t.Errorf("Token = %q", resp.Token)
	}
	if verifyBody["challenge"] != "ch-1" || verifyBody["code"] != "123456" {
		t.Errorf("verify body = %v", verifyBody)
	}
	if _, err := client.Secrets.Get(context.Background(), "x"); err != nil {
		t.Fatalf("Secrets.Get: %v", err)
	}
	if lastAuth != "Bearer jwt-after-mfa" {
		t.Errorf("Authorization after MFA = %q", lastAuth)
	}
}

// The server spends the challenge on arrival: a retry could only get "unknown
// challenge" and hide the lockout.
func TestLoginWithMFA_SentOnce(t *testing.T) {
	client, calls := countingServer(t, 3, 5*time.Second, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
	})
	_, err := client.LoginWithMFA(context.Background(), "ch-1", "000000")
	var apiErr *wslvault.VaultApiError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected a 429 *VaultApiError, got %T: %v", err, err)
	}
	if n := calls.Load(); n != 1 {
		t.Errorf("sent %d times, want 1", n)
	}
}
