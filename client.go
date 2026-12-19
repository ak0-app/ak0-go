// Package ak0 implements the AK0 Product Auth API for server applications.
// Reuse one Client per service key. Keep credentials and raw results on the server.
package ak0

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	Production = "https://ak0.app"
	BOE        = "https://boe.api.ak0.app"
)

type Options struct {
	Origin      string        // Bare HTTPS origin. Defaults to Production.
	Environment string        // Optional check against the service key ("test" or "production").
	Timeout     time.Duration // Per HTTP request. Defaults to ten seconds.
}

// APIError retains the AK0 code and correlation ID, never a raw body or credential.
type APIError struct {
	Status     int
	Code       string
	RequestID  string
	RetryAfter time.Duration
	cause      error
}

func (e *APIError) Error() string { return fmt.Sprintf("AK0 %s (%d)", e.Code, e.Status) }
func (e *APIError) Unwrap() error { return e.cause }

var (
	resourceID   = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)
	serviceKey   = regexp.MustCompile(`^vna1\.(test|production)\.[A-Za-z0-9_-]{1,128}\.[A-Za-z0-9_-]{1,128}\.[A-Za-z0-9_-]{1,128}\.[A-Za-z0-9_-]{43}$`)
	errInvalidID = errors.New("ak0: invalid resource ID")
	errOrigin    = errors.New("ak0: invalid origin")
)

func validID(id string) bool { return resourceID.MatchString(id) }

func origin(raw, environment string) (string, error) {
	if raw == "" {
		return Production, nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery ||
		strings.Contains(raw, "#") || (u.EscapedPath() != "" && u.EscapedPath() != "/") {
		return "", errOrigin
	}
	host := strings.ToLower(u.Hostname())
	loopback := host == "localhost" || host == "127.0.0.1" || host == "::1"
	if u.Scheme != "https" && !(loopback && u.Scheme == "http") {
		return "", errOrigin
	}
	if strings.HasSuffix(u.Host, ":") {
		return "", errOrigin
	}
	if port := u.Port(); port != "" {
		if n, e := strconv.ParseUint(port, 10, 16); e != nil || n == 0 {
			return "", errOrigin
		}
	}
	if strings.HasPrefix(host, "boe-") && ((strings.Contains(host, "-ak0-studio.") && strings.HasSuffix(host, ".workers.dev")) ||
		(environment == "production" && strings.HasSuffix(host, ".ak0.app") && !strings.HasSuffix(host, "-native.ak0.app"))) {
		return "", errOrigin
	}
	return u.Scheme + "://" + u.Host, nil
}

// Client is safe for concurrent use. Do not copy it after creation.
type Client struct {
	base, environment, key string
	http                   *http.Client
	refreshLead            time.Duration
	mu                     sync.Mutex
	current                *exchange
}

func (c *Client) String() string      { return "AK0 client (" + c.environment + ")" }
func (c *Client) GoString() string    { return c.String() }
func (c *Client) Environment() string { return c.environment }

func NewClient(key string) (*Client, error) { return NewClientWithOptions(key, Options{}) }

func NewClientWithOptions(key string, opts Options) (*Client, error) {
	parts := serviceKey.FindStringSubmatch(key)
	if parts == nil {
		return nil, errors.New("ak0: invalid service key")
	}
	env := parts[1]
	if opts.Environment != "" && opts.Environment != env {
		return nil, errors.New("ak0: environment mismatch")
	}
	base, err := origin(opts.Origin, env)
	if err != nil {
		return nil, err
	}
	if opts.Timeout == 0 {
		opts.Timeout = 10 * time.Second
	}
	if opts.Timeout < time.Millisecond || opts.Timeout > 120*time.Second {
		return nil, errors.New("ak0: invalid timeout")
	}
	var seed [2]byte
	if _, err := rand.Read(seed[:]); err != nil {
		return nil, err
	}
	lead := 4000 + (int(seed[0])*256+int(seed[1]))%4001
	return &Client{base: base + "/api", environment: env, key: key, refreshLead: time.Duration(lead) * time.Millisecond,
		http: &http.Client{Timeout: opts.Timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

type ticket struct {
	Value     string `json:"service_ticket"`
	ExpiresAt int64  `json:"expires_at"`
}

type exchange struct {
	done   chan struct{}
	ticket ticket
	err    error
}

// A stale request must never invalidate a newer exchange.
func (c *Client) invalidate(used *exchange) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.current == used {
		c.current = nil
	}
}

// The shared exchange has its own bounded lifetime. Each waiting caller
// can stop waiting without cancelling the exchange for the others.
func (c *Client) getTicket(ctx context.Context) (*exchange, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	c.mu.Lock()
	x := c.current
	if x != nil {
		select {
		case <-x.done:
			if !time.UnixMilli(x.ticket.ExpiresAt).After(time.Now().Add(c.refreshLead)) {
				x = nil
			}
		default:
		}
	}
	if x == nil {
		x = &exchange{done: make(chan struct{})}
		c.current = x
		go c.exchangeTicket(context.WithoutCancel(ctx), x)
	}
	c.mu.Unlock()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-x.done:
		return x, x.err
	}
}

// The HTTP client timeout bounds this single request.
func (c *Client) exchangeTicket(ctx context.Context, x *exchange) {
	x.err = c.send(ctx, "POST", "/v1/service-tickets", c.key, nil, "", policyNormal,
		[]shape{{200, []string{"service_ticket", "expires_at"}, nil}}, &x.ticket)
	if x.err == nil && (x.ticket.ExpiresAt <= time.Now().UnixMilli() ||
		strings.IndexFunc(x.ticket.Value, func(r rune) bool { return r < 33 || r > 126 }) >= 0) {
		x.err = &APIError{Status: 502, Code: "AUTH_TICKET_RESPONSE_INVALID"}
	}
	if x.err != nil {
		c.invalidate(x)
	}
	close(x.done)
}

type policy uint8

const (
	policyNormal policy = iota
	policyOnce
	policyLink
	policyPublic
)

func (c *Client) call(ctx context.Context, method, path string, input any, key *string, p policy, shapes []shape, out any) error {
	var body []byte
	var err error
	if input != nil {
		body, err = json.Marshal(input)
		if err != nil {
			return errors.New("ak0: invalid request body")
		}
	}
	var id string
	if key != nil {
		id = *key
		if id == "" {
			var b [16]byte
			if _, err = rand.Read(b[:]); err != nil {
				return err
			}
			id = hex.EncodeToString(b[:])
		} else if len(id) < 8 || !validID(id) {
			return errors.New("ak0: invalid idempotency key")
		}
	}
	if p == policyPublic {
		return c.send(ctx, method, path, "", body, id, p, shapes, out)
	}
	for attempt := 0; ; attempt++ {
		x, err := c.getTicket(ctx)
		if err != nil {
			return err
		}
		err = c.send(ctx, method, path, x.ticket.Value, body, id, p, shapes, out)
		var api *APIError
		if !errors.As(err, &api) || api.Code != "SERVICE_TICKET_INVALID" {
			return err
		}
		c.invalidate(x)
		if attempt > 0 || p != policyNormal {
			return err
		}
	}
}

type shape struct {
	status    int
	required  []string
	constants map[string]string
}

func matchesResponse(data json.RawMessage, status int, shapes []shape) bool {
	if len(data) > 0 && data[0] == '[' {
		var items []json.RawMessage
		if json.Unmarshal(data, &items) != nil {
			return false
		}
		for _, item := range items {
			if len(item) == 0 || item[0] != '{' || !matchesResponse(item, status, shapes) {
				return false
			}
		}
		return true
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(data, &fields) != nil || fields == nil {
		return false
	}
	for _, s := range shapes {
		if s.status != status {
			continue
		}
		ok := true
		for _, k := range s.required {
			switch string(fields[k]) {
			case "", "null", `""`:
				ok = false
			}
		}
		for k, literal := range s.constants {
			if string(fields[k]) != literal {
				ok = false
			}
		}
		for _, k := range []string{"status", "session_token", "continuation_token", "reauthentication_required"} {
			if fields[k] != nil && !slices.Contains(s.required, k) {
				ok = false
			}
		}
		if ok {
			return true
		}
	}
	return false
}

func (c *Client) send(ctx context.Context, method, path, credential string, body []byte, id string, p policy, shapes []shape, out any) error {
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, bytes.NewReader(body))
	if err != nil {
		return errors.New("ak0: invalid request")
	}
	// Do not let net/http replay a credential-bearing request body.
	req.GetBody = nil
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-Ak0-Environment", c.environment)
	if credential != "" {
		req.Header.Set("Authorization", "Bearer "+credential)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if id != "" {
		req.Header.Set("Idempotency-Key", id)
	}
	failure := func(status int, code string) *APIError {
		if p == policyLink {
			code = "SOCIAL_LINK_UNCONFIRMED"
		}
		return &APIError{Status: status, Code: code, cause: ctx.Err()}
	}
	res, err := c.http.Do(req)
	if err != nil {
		return failure(503, "AUTH_UNAVAILABLE")
	}
	defer res.Body.Close()
	const maxSize = 4 << 20
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxSize+1))
	if err != nil {
		return failure(503, "AUTH_UNAVAILABLE")
	}
	if len(raw) > maxSize {
		return failure(502, "AUTH_RESPONSE_INVALID")
	}
	var envelope struct {
		Data  json.RawMessage `json:"data"`
		Error *struct {
			Code string `json:"code"`
		} `json:"error"`
		ID string `json:"request_id"`
	}
	err = json.Unmarshal(raw, &envelope)
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		api := failure(res.StatusCode, "AUTH_RESPONSE_ERROR")
		if err == nil && envelope.Error != nil && envelope.Error.Code != "" {
			api.Code = envelope.Error.Code
		}
		api.RequestID = envelope.ID
		if seconds, e := strconv.ParseUint(res.Header.Get("Retry-After"), 10, 32); e == nil {
			api.RetryAfter = time.Duration(seconds) * time.Second
		}
		return api
	}
	decoder := json.NewDecoder(bytes.NewReader(envelope.Data))
	decoder.UseNumber()
	if err != nil || envelope.Error != nil || !matchesResponse(envelope.Data, res.StatusCode, shapes) || decoder.Decode(out) != nil {
		api := failure(502, "AUTH_RESPONSE_INVALID")
		api.RequestID = envelope.ID
		return api
	}
	return nil
}
