# AK0 Auth for Go

Use this server SDK to register users, sign them in, handle multi-factor authentication (MFA), and manage sessions. It requires Go 1.22 or later and uses only the standard library.

Keep service keys, service tickets, session tokens, and MFA continuation tokens on the server. Create one `*ak0.Client` per service key and share it across goroutines.

## Install

Run this command from your Go module.

```sh
go get github.com/ak0-app/ak0-go@v1.0.1
```

Import the SDK with `import ak0 "github.com/ak0-app/ak0-go"`.

### Use a local copy

To build from a local checkout or the AK0 examples archive, copy the SDK directory to `third_party/sdk-go` in your project. Run these commands from the project root. The placeholder version `v0.0.0` is only for this local replacement.

```sh
go mod edit -require=github.com/ak0-app/ak0-go@v0.0.0
go mod edit -replace=github.com/ak0-app/ak0-go=./third_party/sdk-go
```

## Check your configuration

1. Create a Sandbox app in AK0 Studio and grant its service key the `auth:challenge` scope.
2. Use your server's secret manager to set `AK0_APP_SERVICE_KEY`.
3. From the SDK directory, run the [readiness example](example/main.go).

```sh
go run ./example
```

The example exchanges the key for a service ticket and checks the email configuration. It does not send an email. A delivery status of `not_checked` means actual delivery is unverified.

The default API origin is `https://ak0.app`. For a key issued on BOE, set `AK0_API_ORIGIN=https://boe.api.ak0.app` when running the example. In application code, use `ak0.NewClientWithOptions(key, ak0.Options{Origin: ak0.BOE})`. The SDK appends `/api/v1` and applies a 10-second timeout to each HTTP request. Use the caller's `context.Context` to set a deadline for the entire operation.

The service key selects the app environment. Sandbox uses `test` and Live uses `production`. Set `Options.Environment` to reject keys for any other environment.

## Sign in and validate a session

Initialize the client at startup with `client, err := ak0.NewClient(os.Getenv("AK0_APP_SERVICE_KEY"))` and check `err`. Password sign-in requires `auth:login` and session validation requires `sessions:validate`. Pass the stable user ID assigned by your application. If a user enters an email address, look up the ID in your own directory first.

```go
package account

import (
	"context"

	ak0 "github.com/ak0-app/ak0-go"
)

func SignIn(ctx context.Context, client *ak0.Client, userID, password string) (ak0.LoginResult, error) {
	return client.LoginWithPassword(ctx, ak0.LoginWithPasswordRequest{
		UserID: userID, Password: password,
	})
}

func CurrentUser(ctx context.Context, client *ak0.Client, token string) (string, bool, error) {
	state, err := client.ValidateSession(ctx, ak0.ValidateSessionRequest{SessionToken: token})
	if err != nil || !state.Active {
		return "", false, err
	}
	return state.UserID, true, nil
}
```

Check `err` before reading `result.Status`.

- When `result.Status == "authenticated"`, store `result.SessionToken` in a server-side session. Return only your application's session ID to the client.
- When `result.Status == "mfa_required"`, use `result.NextStep` and `result.Methods` to prompt for enrollment or verification. Bind `result.ContinuationToken` to the current sign-in attempt. Use `VerifyTOTP` to verify a TOTP code.

## Other authentication flows

| Task | Methods | Required scope |
| --- | --- | --- |
| Register a user | `StartRegistration`, `FinishRegistration` | `auth:register` |
| Sign in with an email code | `StartEmailLogin`, `FinishEmailLogin` | `auth:login` |
| Refresh a session | `RefreshSession` | `sessions:refresh` |
| Revoke a session | `RevokeSession` | `sessions:revoke` |

To request a session during registration, set `IssueSession` to a pointer to `true` and also grant `auth:login`. Create the session only when `result.Status == "authenticated"`. Registration may still require MFA.

## Errors and retries

Declare `var api *ak0.APIError` and use `errors.As(err, &api)` to inspect `Status`, `Code`, `RequestID`, and `RetryAfter`. If AK0 rate-limits a request, wait for the indicated interval before retrying.

For writes that support idempotency, the SDK generates a fresh key by default. If you may need to retry a write or check its outcome, set `IdempotencyKey` on the first attempt and reuse that key for the same request. Keys must contain 8 to 128 ASCII letters, digits, underscores, or hyphens.

On `SERVICE_TICKET_INVALID`, the SDK obtains a new ticket and retries eligible requests once. The SDK does not retry the final step of a passkey flow, social sign-in, social registration, or account linking. It also does not retry unlinking. On `SOCIAL_LINK_UNCONFIRMED`, call `GetUserOperation` with the original user and operation IDs to check the outcome.

WebAuthn fields `PublicKey` and `Response` use `json.RawMessage` to preserve extension fields.

## Development

Run `go test -race ./...` against a local mock server. Run `go doc -all .` to view the API reference with methods and scopes. See the [OpenAPI specification](https://ak0.app/docs/openapi.json) for field definitions.
