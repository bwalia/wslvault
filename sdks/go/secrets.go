package wslvault

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"time"
)

// SecretsClient provides methods for the KV secrets engine.
//
// Access via [Client.Secrets].
type SecretsClient struct {
	c *Client
}

// Get reads a secret at path and returns its data and metadata.
//
//	secret, err := client.Secrets.Get(ctx, "prod/database/password")
//	if err != nil { ... }
//	fmt.Println(secret.Data["password"])
func (s *SecretsClient) Get(ctx context.Context, path string) (*SecretData, error) {
	// On the wire `data` is base64(JSON object); the outer field shadows the
	// embedded map so the rest of the response decodes straight into SecretData.
	var raw struct {
		SecretData
		Data string `json:"data"`
	}
	if err := s.c.do(ctx, "GET", "/v1/secret/data/"+escapePath(path), requestOptions{expectBody: true}, &raw); err != nil {
		return nil, err
	}
	plain, err := base64.StdEncoding.DecodeString(raw.Data)
	if err != nil {
		return nil, fmt.Errorf("wslvault: secret data is not valid base64: %w", err)
	}
	out := raw.SecretData
	if err := json.Unmarshal(plain, &out.Data); err != nil {
		return nil, fmt.Errorf("wslvault: secret data is not a JSON object: %w", err)
	}
	return &out, nil
}

// Put writes data to a secret at path. If the secret already exists a new
// version is created. The response contains the newly created version number.
func (s *SecretsClient) Put(ctx context.Context, path string, data map[string]interface{}) (*WriteResponse, error) {
	plain, err := json.Marshal(data)
	if err != nil {
		return nil, fmt.Errorf("wslvault: encode secret data: %w", err)
	}
	// The server takes `data` as base64 of the stored bytes, not as an object.
	body := map[string]interface{}{"data": base64.StdEncoding.EncodeToString(plain)}
	var out WriteResponse
	if err := s.c.do(ctx, "POST", "/v1/secret/data/"+escapePath(path), requestOptions{body: body, expectBody: true}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Delete soft-deletes specific versions of a secret. Pass an empty slice (or
// nil) to delete the current (latest) version. A soft-deleted version can no
// longer be read, and there is no undelete yet; its ciphertext stays stored
// until [Destroy] wipes it.
func (s *SecretsClient) Delete(ctx context.Context, path string, versions []int) error {
	if versions == nil {
		versions = []int{}
	}
	body := SecretDeleteRequest{Versions: versions}
	return s.c.do(ctx, "POST", "/v1/secret/delete/"+escapePath(path), requestOptions{body: body, expectBody: false}, nil)
}

// Destroy permanently removes specific versions of a secret, wiping the
// ciphertext that [Delete] keeps.
func (s *SecretsClient) Destroy(ctx context.Context, path string, versions []int) error {
	if versions == nil {
		versions = []int{}
	}
	body := SecretDeleteRequest{Versions: versions}
	return s.c.do(ctx, "POST", "/v1/secret/destroy/"+escapePath(path), requestOptions{body: body, expectBody: false}, nil)
}

// List returns all secret paths stored under prefix.
func (s *SecretsClient) List(ctx context.Context, prefix string) (*ListResponse, error) {
	params := map[string]string{"prefix": prefix}
	var out ListResponse
	if err := s.c.do(ctx, "GET", "/v1/secret/list", requestOptions{params: params, expectBody: true}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// GetRotationSchedule reads the rotation schedule of the secret at path. A
// schedule belongs to the region it was set in: another region shows none.
func (s *SecretsClient) GetRotationSchedule(ctx context.Context, path string) (*RotationSchedule, error) {
	return s.rotationSchedule(ctx, "GET", path, nil)
}

// SetRotationSchedule makes the secret at path due for rotation every
// interval (1 hour to 10 years, whole seconds): once it is due, the vault
// POSTs a reminder to webhookURL, which must be https to a public host on port
// 443 (another port is an error, without a request). A shorter interval brings
// a pending reminder forward; a longer one takes effect from the next confirmed
// rotation. The schedule belongs to the region it is set in: only that region
// reminds, and it is not replicated.
func (s *SecretsClient) SetRotationSchedule(ctx context.Context, path string, interval time.Duration, webhookURL string) (*RotationSchedule, error) {
	if interval%time.Second != 0 {
		return nil, fmt.Errorf("wslvault: rotation interval %s is not a whole number of seconds", interval)
	}
	// A URL Go cannot parse is left to the server to refuse.
	if u, err := url.Parse(webhookURL); err == nil && u.Port() != "" {
		if n, err := strconv.Atoi(u.Port()); err != nil || n != 443 {
			return nil, fmt.Errorf("wslvault: webhook URL names port %s: webhooks are sent to 443 only", u.Port())
		}
	}
	body := map[string]interface{}{
		"interval_seconds": int64(interval / time.Second),
		"webhook_url":      webhookURL,
	}
	return s.rotationSchedule(ctx, "PUT", path, body)
}

// ClearRotationSchedule removes the rotation schedule of the secret at path.
// Clearing a secret that has none succeeds.
func (s *SecretsClient) ClearRotationSchedule(ctx context.Context, path string) (*RotationSchedule, error) {
	return s.rotationSchedule(ctx, "DELETE", path, nil)
}

func (s *SecretsClient) rotationSchedule(ctx context.Context, method, path string, body interface{}) (*RotationSchedule, error) {
	var out RotationSchedule
	opts := requestOptions{body: body, expectBody: true}
	if err := s.c.do(ctx, method, "/v1/secret/rotation-schedule/"+escapePath(path), opts, &out); err != nil {
		return nil, err
	}
	return &out, nil
}
