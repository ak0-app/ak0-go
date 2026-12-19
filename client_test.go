package ak0_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ak0 "github.com/ak0-app/ak0-go"
)

func key(env string) string { return "vna1." + env + ".workspace.app.key." + strings.Repeat("a", 43) }

func fixture(t *testing.T, handle http.HandlerFunc) *ak0.Client {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Ak0-Environment") != "test" {
			t.Error("missing environment")
		}
		if r.URL.Path == "/api/v1/service-tickets" {
			if r.Method != "POST" || r.Header.Get("Authorization") != "Bearer "+key("test") || r.Header.Get("Idempotency-Key") != "" {
				t.Error("bad ticket request")
			}
		} else if r.Header.Get("Authorization") == "Bearer "+key("test") {
			t.Error("service key sent on wrong route")
		}
		handle(w, r)
	}))
	t.Cleanup(server.Close)
	c, err := ak0.NewClientWithOptions(key("test"), ak0.Options{Origin: server.URL, Timeout: 3 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func exchange(w http.ResponseWriter, token string, ttl time.Duration) {
	fmt.Fprintf(w, `{"data":{"service_ticket":%q,"expires_at":%d}}`, token, time.Now().Add(ttl).UnixMilli())
}

func checkError(t *testing.T, err error, code string) *ak0.APIError {
	t.Helper()
	var api *ak0.APIError
	if !errors.As(err, &api) || api.Code != code {
		t.Fatalf("expected %s, got %v", code, err)
	}
	return api
}

func TestConfig(t *testing.T) {
	for _, env := range []string{"test", "production"} {
		for _, origin := range []string{ak0.Production, ak0.BOE} {
			c, err := ak0.NewClientWithOptions(key(env), ak0.Options{Origin: origin})
			if err != nil || c.Environment() != env || strings.Contains(fmt.Sprintf("%#v", c), key(env)) {
				t.Error("bad configuration")
			}
		}
	}
	if _, err := ak0.NewClient("invalid"); err == nil {
		t.Error("accepted invalid key")
	}
	for _, opts := range []ak0.Options{{Environment: "test"}, {Timeout: -1}, {Origin: "http://example.test"},
		{Origin: "https://example.test/api"}, {Origin: "https://user@example.test"}, {Origin: "https://example.test#fragment"},
		{Origin: "https://boe-branch.ak0.app"}, {Origin: "https://boe-abc-ak0-studio.a.workers.dev"}} {
		if _, err := ak0.NewClientWithOptions(key("production"), opts); err == nil {
			t.Error("accepted invalid config")
		}
	}
	c := fixture(t, func(w http.ResponseWriter, r *http.Request) { t.Error("unexpected network request") })
	if _, err := c.GetUser(context.Background(), "../bad"); err == nil {
		t.Error("bad resource ID")
	}
	if _, err := c.StartEmailLogin(context.Background(), ak0.StartEmailLoginRequest{IdempotencyKey: "bad"}); err == nil {
		t.Error("bad idempotency key")
	}
}

func TestConcurrentTicketAndExpiry(t *testing.T) {
	var exchanges atomic.Int32
	c := fixture(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/health":
			if r.Header.Get("Authorization") != "" {
				t.Error("unexpected authorization")
			}
			io.WriteString(w, `{"data":{"environment":"test"}}`)
		case "/api/v1/service-tickets":
			if exchanges.Add(1) == 1 {
				exchange(w, "short", time.Second)
			} else {
				exchange(w, "shared", time.Minute)
			}
		case "/api/v1/sessions/validate":
			expected := "Bearer shared"
			if exchanges.Load() == 1 {
				expected = "Bearer short"
			}
			if r.Header.Get("Authorization") != expected || r.Header.Get("Idempotency-Key") != "" {
				t.Error("wrong credentials")
			}
			io.WriteString(w, `{"data":{"active":false}}`)
		default:
			t.Error("unexpected path")
		}
	})
	ctx := context.Background()
	health, err := c.GetHealth(ctx)
	if err != nil || health.Environment != "test" {
		t.Fatal("bad health")
	}
	check := func() {
		s, err := c.ValidateSession(ctx, ak0.ValidateSessionRequest{SessionToken: "example"})
		if err != nil || s.Active {
			t.Errorf("bad inactive session: %v", err)
		}
	}
	check()
	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() { defer wg.Done(); check() }()
	}
	wg.Wait()
	if exchanges.Load() != 2 {
		t.Fatalf("got %d exchanges", exchanges.Load())
	}
}

func TestRefreshKeepsBodyAndKey(t *testing.T) {
	var mu sync.Mutex
	var count int
	var first string
	c := fixture(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.URL.Path {
		case "/api/v1/service-tickets":
			count++
			exchange(w, fmt.Sprint(count), time.Minute)
		case "/api/v1/sign-ins/password":
			if r.Header.Get("Authorization") != fmt.Sprint("Bearer ", count) {
				t.Error("bad ticket")
			}
			id := r.Header.Get("Idempotency-Key")
			if len(id) < 8 || first != "" && id != first {
				t.Error("idempotency key changed")
			}
			first = id
			var body map[string]any
			if json.NewDecoder(r.Body).Decode(&body) != nil || len(body) != 3 || body["user_id"] != "u" || body["password"] != "test" || body["session_context"] == nil {
				t.Error("bad JSON")
			}
			if count == 1 {
				w.WriteHeader(401)
				io.WriteString(w, `{"error":{"code":"SERVICE_TICKET_INVALID"}}`)
				return
			}
			w.WriteHeader(202)
			io.WriteString(w, `{"data":{"status":"mfa_required","next_step":"verify","continuation_token":"example","methods":["totp"],"expires_at":"later"}}`)
		case "/api/v1/sign-ins/email/start":
			if r.Header.Get("Idempotency-Key") != "operation-123" {
				t.Error("missing caller key")
			}
			w.WriteHeader(202)
			io.WriteString(w, `{"data":{"challenge_token":"challenge","expires_at":"later","delivery_status":"queued"}}`)
		default:
			t.Error("unexpected route")
		}
	})
	ctx := context.Background()
	result, err := c.LoginWithPassword(ctx, ak0.LoginWithPasswordRequest{UserID: "u", Password: "test", SessionContext: &ak0.SessionClientContext{Browser: "Example"}})
	if err != nil || result.Status != "mfa_required" || result.SessionToken != "" || result.ContinuationToken != "example" {
		t.Fatalf("bad MFA result: %v", err)
	}
	challenge, err := c.StartEmailLogin(ctx, ak0.StartEmailLoginRequest{UserID: "u", IdempotencyKey: "operation-123"})
	if err != nil || challenge.ChallengeToken != "challenge" {
		t.Fatal("bad challenge")
	}
}

func TestNoReplayAndErrors(t *testing.T) {
	var exchanges, completions atomic.Int32
	c := fixture(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/service-tickets":
			exchanges.Add(1)
			exchange(w, "example", time.Minute)
		case "/api/v1/sign-ins/passkey/finish", "/api/v1/social/sign-ins/finish":
			completions.Add(1)
			w.WriteHeader(401)
			io.WriteString(w, `{"error":{"code":"SERVICE_TICKET_INVALID"}}`)
		case "/api/v1/social/links/finish":
			io.WriteString(w, `{"data":{}}`)
		case "/api/v1/users/u":
			http.Redirect(w, r, "/redirected", 307)
		case "/api/v1/users":
			if q := r.URL.Query(); q.Get("cursor") != "a+b&c" || q.Get("state") != "active" || q.Get("page_size") != "4" {
				t.Error("bad query")
			}
			w.Header().Set("Retry-After", "60")
			w.WriteHeader(429)
			io.WriteString(w, `{"error":{"code":"RATE_LIMITED"},"request_id":"r1"}`)
		case "/api/v1/sessions/validate":
			io.WriteString(w, `{"data":{"active":true}}`)
		default:
			t.Error("unexpected redirect or path")
		}
	})
	ctx := context.Background()
	_, err := c.FinishPasskeyLogin(ctx, ak0.FinishPasskeyLoginRequest{Response: json.RawMessage(`{}`)})
	checkError(t, err, "SERVICE_TICKET_INVALID")
	_, err = c.FinishSocialLogin(ctx, ak0.FinishSocialLoginRequest{})
	checkError(t, err, "SERVICE_TICKET_INVALID")
	_, err = c.FinishSocialLink(ctx, ak0.FinishSocialLinkRequest{})
	checkError(t, err, "SOCIAL_LINK_UNCONFIRMED")
	if exchanges.Load() != 3 || completions.Load() != 2 {
		t.Error("unexpected replay")
	}
	_, err = c.GetUser(ctx, "u")
	if checkError(t, err, "AUTH_RESPONSE_ERROR").Status != 307 {
		t.Error("redirect followed")
	}
	size := uint64(4)
	_, err = c.ListUsers(ctx, ak0.ListUsersRequest{Cursor: "a+b&c", State: "active", PageSize: &size})
	api := checkError(t, err, "RATE_LIMITED")
	if api.RetryAfter != time.Minute || api.RequestID != "r1" {
		t.Error("missing retry data")
	}
	_, err = c.ValidateSession(ctx, ak0.ValidateSessionRequest{})
	checkError(t, err, "AUTH_RESPONSE_INVALID")
}

func TestCancellationWhileWaitingForTicket(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	c := fixture(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/service-tickets" {
			close(started)
			<-release
			exchange(w, "ticket", time.Minute)
			return
		}
		io.WriteString(w, `{"data":{"active":false}}`)
	})
	done := make(chan error, 1)
	go func() { _, err := c.ValidateSession(context.Background(), ak0.ValidateSessionRequest{}); done <- err }()
	<-started
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := c.ValidateSession(ctx, ak0.ValidateSessionRequest{})
	close(release)
	if !errors.Is(err, context.Canceled) {
		t.Error("ignored cancellation")
	}
	if err := <-done; err != nil {
		t.Error(err)
	}
}

func TestInitiatorCancellationDoesNotCancelSharedTicket(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	var exchanges atomic.Int32
	c := fixture(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/service-tickets" {
			if exchanges.Add(1) == 1 {
				close(started)
			}
			<-release
			exchange(w, "ticket", time.Minute)
			return
		}
		io.WriteString(w, `{"data":{"active":false}}`)
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := c.ValidateSession(ctx, ak0.ValidateSessionRequest{})
		done <- err
	}()
	<-started
	cancel()
	err := <-done
	close(release)
	if !errors.Is(err, context.Canceled) {
		t.Error("caller failed to cancel")
	}
	if _, err := c.ValidateSession(context.Background(), ak0.ValidateSessionRequest{}); err != nil {
		t.Fatal(err)
	}
	if exchanges.Load() != 1 {
		t.Error("ticket exchange was restarted")
	}
}
