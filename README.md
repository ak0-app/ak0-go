# AK0 Auth for Go

适用于 Go 1.22 及以上的服务端 SDK，只依赖标准库。每个应用环境创建一个 `*ak0.Client`，在多个 goroutine 间复用。服务密钥、短期票据、会话令牌和 MFA 续步只保存在后端。

## 安装

```sh
go get github.com/ak0-app/ak0-go@v1.0.1
```

在服务端项目中使用 `import ak0 "github.com/ak0-app/ak0-go"`。

## 本地接入

把整个 `sdk-go` 目录放到 Go 项目下的 `third_party/sdk-go`。在项目根目录执行以下命令，添加本地模块依赖。路径里的 `v0.0.0` 只用于本地替换。

```sh
go mod edit -require=github.com/ak0-app/ak0-go@v0.0.0
go mod edit -replace=github.com/ak0-app/ak0-go=./third_party/sdk-go
```

在 Studio 创建 Sandbox 应用。通过服务端密钥管理器提供带 `auth:challenge` 权限的 `AK0_APP_SERVICE_KEY`。在 SDK 目录执行 `go run ./example`，验证换票和发信配置。这个示例不发邮件，`not_checked` 表示尚未验证实际送达。

默认连接生产平台 `https://ak0.app`。使用 BOE 平台签发的密钥时，示例从 `AK0_API_ORIGIN` 读取 `https://boe.api.ak0.app`，业务代码用 `ak0.NewClientWithOptions(key, ak0.Options{Origin: ak0.BOE})`。SDK 自动添加 `/api/v1`。Sandbox 和 Live 分别由密钥里的 `test` 和 `production` 决定，可用 `Options.Environment` 要求精确匹配。单次 HTTP 请求默认超时 10 秒。使用调用方的 context 控制整次调用。

## 登录与会话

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
    if err != nil || !state.Active { return "", false, err }
    return state.UserID, true, nil
}
```

服务启动时用 `client, err := ak0.NewClient(os.Getenv("AK0_APP_SERVICE_KEY"))` 初始化并检查错误。登录要求 `auth:login`，会话检查要求 `sessions:validate`。传入应用分配的稳定用户 ID。邮箱登录先从自己的邮箱目录查到该 ID。

- 先检查 `err`，只有 `result.Status == "authenticated"` 时才能建立会话。保存 `result.SessionToken` 到服务端会话，向客户端发自己的会话标识。
- `result.Status == "mfa_required"` 要求继续验证或绑定。按 `result.NextStep` 和 `result.Methods` 展示可用方式。将 `result.ContinuationToken` 绑定到当前登录流程。TOTP 验证使用 `VerifyTOTP`。
- 注册使用 `StartRegistration` 和 `FinishRegistration`，要求 `auth:register`。请求同时签发会话时把 `IssueSession` 设为指向 true 的指针并授予 `auth:login`。注册成功也可能需要继续 MFA。
- 邮箱验证码登录使用 `StartEmailLogin` 和 `FinishEmailLogin`。会话续期和撤销使用 `RefreshSession`、`RevokeSession`，分别需要 `sessions:refresh`、`sessions:revoke`。

## 错误与重试

用 `var api *ak0.APIError` 和 `errors.As(err, &api)` 读取 `Status`、`Code`、`RequestID` 和 `RetryAfter`。限流时按返回时间等待。带幂等键的写操作默认生成新键。如果准备在失败后核对或重试，首次调用就指定 `IdempotencyKey`，相同请求复用同一个键。键长 8 至 128，只允许 ASCII 字母、数字、下划线和连字符。

SDK 只在收到 `SERVICE_TICKET_INVALID` 时对允许重试的操作重新换票并重试一次。Passkey 完成步骤、社交登录或注册完成、绑定完成和解绑不自动重放。收到 `SOCIAL_LINK_UNCONFIRMED` 时用原用户 ID 和操作 ID 调用 `GetUserOperation` 对账。WebAuthn 的 `PublicKey` 和 `Response` 使用 `json.RawMessage` 传递，保留扩展字段。

本地执行 `go test -race ./...` 使用回环模拟服务。执行 `go doc -all .` 查看完整方法和权限。字段定义见 [OpenAPI](https://ak0.app/docs/openapi.json)。
