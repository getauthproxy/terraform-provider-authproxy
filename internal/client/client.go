// Package client calls AuthProxy's control-plane API (the route registry, ADR-023) as the signed-in person.
package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/getauthproxy/terraform-provider-authproxy/internal/auth"
)

// TokenSource is what the client needs from auth.Source.
type TokenSource interface {
	Token(ctx context.Context) (*auth.Token, error)
	Invalidate()
	// LoginCommand fixes a missing or read-only sign-in (`authproxy login --staging --profile work`).
	LoginCommand() string
}

// maxRetries for a 429 or 503 on an idempotent request; maxRetryWait caps one wait.
const (
	maxRetries   = 3
	maxRetryWait = 30 * time.Second
)

// Client sends JSON requests to the sign-in's API origin with its bearer token.
type Client struct {
	Tokens    TokenSource
	HTTP      *http.Client
	UserAgent string
	// Sleep waits before a retry (tests replace it).
	Sleep func(ctx context.Context, d time.Duration) error
}

// New returns a client with a 60-second request timeout.
func New(tokens TokenSource, userAgent string) *Client {
	return &Client{Tokens: tokens, HTTP: &http.Client{Timeout: 60 * time.Second}, UserAgent: userAgent}
}

// APIError is a non-2xx answer: AuthProxy errors are `{ message, code }`.
type APIError struct {
	Status  int
	Code    string
	Message string
	// Retried: an earlier attempt of the same request was answered 429 or 503, and may have been applied all the same.
	Retried bool
}

func (e *APIError) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("AuthProxy answered %d (%s): %s", e.Status, e.Code, e.Message)
	}
	return fmt.Sprintf("AuthProxy answered %d: %s", e.Status, e.Message)
}

// IsNotFound reports a 404 (the object is gone).
func IsNotFound(err error) bool {
	var e *APIError
	return errors.As(err, &e) && e.Status == http.StatusNotFound
}

// ErrReadOnly: the sign-in has no `dashboard:write`, checked before any write is sent.
var ErrReadOnly = errors.New("this AuthProxy sign-in can only read")

// readOnlyError wraps ErrReadOnly with the login command for this sign-in.
func readOnlyError(login string) error {
	return fmt.Errorf("%w: run `%s` (without --read-only) to apply changes", ErrReadOnly, login)
}

// Path joins escaped segments: Path("api", org, "service-accounts", slug) → "/api/acme/service-accounts/ci".
func Path(segments ...string) string {
	parts := make([]string, len(segments))
	for i, s := range segments {
		parts[i] = url.PathEscape(s)
	}
	return "/" + strings.Join(parts, "/")
}

// Do sends one request. `body` is sent as JSON when not nil; a 2xx JSON answer is decoded into `out` when not nil.
// A write (any method but GET) needs a sign-in with `dashboard:write`. A 401 asks the CLI for a new token, once. A 429
// or 503 is retried for GET, PATCH and DELETE (idempotent here), honouring Retry-After; a POST never is (it may have
// created something).
func (c *Client) Do(ctx context.Context, method, path string, query url.Values, body, out any) error {
	var payload []byte
	if body != nil {
		var err error
		if payload, err = json.Marshal(body); err != nil {
			return err
		}
	}
	refreshed, retries := false, 0
	for {
		tok, err := c.Tokens.Token(ctx)
		if err != nil {
			return err
		}
		if method != http.MethodGet && !tok.CanWrite() {
			return readOnlyError(c.Tokens.LoginCommand())
		}
		status, header, data, err := c.send(ctx, tok, method, path, query, payload)
		if err != nil {
			return err
		}
		if status == http.StatusUnauthorized && !refreshed {
			refreshed = true
			c.Tokens.Invalidate()
			continue
		}
		if (status == http.StatusTooManyRequests || status == http.StatusServiceUnavailable) &&
			method != http.MethodPost && retries < maxRetries {
			retries++
			if err := c.sleep(ctx, retryWait(header, retries)); err != nil {
				return err
			}
			continue
		}
		if status < 200 || status > 299 {
			record(method, path, query, payload, status, nil, nil)
			e := &APIError{Status: status, Retried: retries > 0}
			var parsed struct {
				Message string `json:"message"`
				Code    string `json:"code"`
			}
			if json.Unmarshal(data, &parsed) == nil && parsed.Message != "" {
				e.Message, e.Code = parsed.Message, parsed.Code
			} else {
				e.Message = http.StatusText(status)
			}
			return e
		}
		if out != nil {
			if err := json.Unmarshal(data, out); err != nil {
				return fmt.Errorf("decoding AuthProxy's answer to %s %s: %w", method, path, err)
			}
		}
		record(method, path, query, payload, status, data, out)
		return nil
	}
}

func (c *Client) sleep(ctx context.Context, d time.Duration) error {
	if c.Sleep != nil {
		return c.Sleep(ctx, d)
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// retryWait: Retry-After in seconds when given (capped), else 1 s, 2 s, 4 s.
func retryWait(h http.Header, attempt int) time.Duration {
	if s, err := strconv.Atoi(strings.TrimSpace(h.Get("Retry-After"))); err == nil && s >= 0 {
		d := time.Duration(s) * time.Second
		if d > maxRetryWait {
			d = maxRetryWait
		}
		return d
	}
	return time.Duration(1<<(attempt-1)) * time.Second
}

func (c *Client) send(ctx context.Context, tok *auth.Token, method, path string, query url.Values, payload []byte) (int, http.Header, []byte, error) {
	u := strings.TrimRight(tok.APIBase, "/") + path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	var reader io.Reader
	if payload != nil {
		reader = bytes.NewReader(payload)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, reader)
	if err != nil {
		return 0, nil, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+tok.AccessToken)
	req.Header.Set("Accept", "application/json")
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.UserAgent != "" {
		req.Header.Set("User-Agent", c.UserAgent)
	}
	httpClient := c.HTTP
	if httpClient == nil {
		httpClient = http.DefaultClient
	}
	// Never follow a redirect: the bearer is bound to this origin.
	noRedirect := *httpClient
	noRedirect.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := noRedirect.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return 0, nil, nil, err
	}
	return resp.StatusCode, resp.Header, data, nil
}
