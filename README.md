# lark-gateway

lark-gateway 为每个飞书自建应用维护一条上游 WebSocket。消费者共享飞书 App ID，各自使用网关签发的 App Secret。网关按消费者的事件订阅、飞书 scopes 和回包授权分发消息，再按 method 和 path 授权业务 OpenAPI 请求。管理控制台使用 OIDC 和 shadcn/ui。

- [完整 OpenAPI](openapi.yaml) · [普通用户 API](docs/openapi.user.yaml) · [管理员 API](docs/openapi.admin.yaml)
- [代理路由与授权规则](internal/gateway/permissions.go) · [WebSocket 事件规则](internal/gateway/events.go)

## 部署

请在身份提供方注册一个公开客户端，使用 Authorization Code + PKCE，回调地址为 `https://gateway.example.org/lark-gateway/`。向网关签发 JWT access token，`aud` 要与网关配置一致，JWT 头的 `typ` 使用 `at+jwt`，也支持身份提供方的 `typ: Bearer` claim。浏览器请求 `openid profile email` 和网关的 resource。身份提供方需允许该控制台源访问 browser OAuth 端点。

若身份提供方使用 `audience` 请求参数，在 Helm 设置 `configuration.oidcAudienceParameter: audience`。若换票端点未开放跨域，可设置 `configuration.oidcProxyTokenEndpoint: true` 以启用同源 PKCE 换票。若提供方签发的 access JWT 未标明类型，可设置 `configuration.oidcRequireClientID: true`，要求签名声明包含匹配的 `client_id`、`jti` 和与浏览器 client ID 不同的 API audience。

创建网关自己的数据库加密密钥。管理员在控制台注册飞书应用时直接填写应用的 App Secret。

```bash
kubectl create namespace lark-gateway
kubectl -n lark-gateway create secret generic lark-gateway-encryption \
  --from-literal=encryption-key="$(openssl rand -base64 32)"
```

以下是 `values.production.yaml` 示例。将 issuer、audience、client ID、管理员的 OIDC subject、Ingress 和镜像地址改为部署值。

```yaml
configuration:
  publicURL: https://gateway.example.org
  oidcIssuer: https://idp.example.org
  oidcAudience: https://gateway.example.org
  oidcClientID: lark-gateway
  admins:
    - issuer: https://idp.example.org
      subject: "<管理员在 OIDC 中的 sub>"
  trustedProxies: []
ingress:
  enabled: true
  className: nginx
  host: gateway.example.org
  tlsSecret: gateway-tls
storage:
  size: 10Gi
```

从源码目录部署。

```bash
helm upgrade --install lark-gateway deploy/helm/lark-gateway \
  -n lark-gateway -f values.production.yaml
```

仓库发布后可用 OCI chart 部署。私有制品需要先登录 GHCR，私有镜像可通过 `pullSecrets` 引用集群中的镜像拉取凭据。

```bash
printf '%s' "$GHCR_TOKEN" | helm registry login ghcr.io --username "$GHCR_USER" --password-stdin
helm upgrade --install lark-gateway oci://ghcr.io/<组织>/charts/lark-gateway \
  --version <版本> -n lark-gateway -f values.production.yaml
```

Chart 使用单副本、`Recreate` 和持久卷。网关将内部应用 UUID、消费凭据、成员关系和审计保存在 SQLite 中。升级会重建连接。备份数据库和对应的加密密钥。入口代理应支持 WebSocket 升级和流式响应，保留根域名下的 `/callback/ws/endpoint`、`/ws/v2` 和 `/open-apis/`，并在访问日志中省略握手票据。配置 `trustedProxies` 后，网关仅信任由这些代理传入的客户端地址链。

## 接入

1. 在飞书开放平台启用长连接订阅，发布应用的事件、回调和 scopes。网关为每个注册应用向飞书发起长连接。
2. 在控制台注册应用，创建消费者，勾选飞书 scopes 和事件，按昵称或邮箱搜索初始维护者。同一应用只有一个未删除的消费者可开启 `allow_websocket_response`。
3. 将飞书 App ID、消费者的 App Secret 和网关域名配置为 botmux 的 `larkAppId`、`larkAppSecret` 和 `openApiBaseUrl`。同一进程中并用多个消费者时，为每个身份配置独立的 SDK token 缓存。
4. 使用原始 WebSocket 客户端读取其他消费者的回包副本时，先按 pbbp2 的 `biz_rt` 和响应体识别回包。

网关从飞书公开文档和官方 CLI 定义生成[应用身份路由权限表](internal/gateway/feishu_permissions.json)，覆盖日历、云文档、云空间、多维表格和即时消息等模块。请求使用消费者的 tenant token，网关按方法、路径和 scopes 授权，再携带真实应用 token 流式转发原始请求与响应。需要字段权限的接口会检查真实应用是否能够返回消费者无权访问的字段。凭据签发和应用授权管理由网关单独处理，用户身份专用或缺少权限定义的业务路由返回 403。

WebSocket 按[飞书事件权限表](internal/gateway/feishu_events.json)授权投递，覆盖即时消息、云文档、任务、通讯录、审批和企业会议等可通过应用身份订阅的事件。支持两版事件格式。消费者需订阅对应 event type，并具备该事件和实际载荷字段所要求的 scopes。日历变更、邮箱通知等只支持用户身份订阅的事件排除在第一期范围内。按资源订阅的事件仍需按飞书要求完成资源订阅。

运行 `python3 scripts/build-feishu-permissions.py --cache /tmp/lark-gateway-feishu-docs` 更新两份权限表。生成结果保留官方来源及排除原因。应用内嵌该快照，部署后自动使用随构建发布的规则。复核新增规则时需检查身份专用权限、组合权限和字段权限。

消费者表单读取飞书应用的权限和订阅。读取应用详情或版本信息可能需要 `application:application:self_manage`。当订阅详情缺失时，事件候选会使用网关支持的类型。

## 本地开发与发布

```bash
npm ci --prefix web
npm run build --prefix web
go test -race ./...
go run ./cmd/lark-gateway
```

前端的 API 路径、请求和响应类型由 `openapi.yaml` 生成。更新规范后运行 `npm --prefix web run generate:api`。CI 和发布流程会检查生成文件与规范是否一致。

启动时配置 `LARK_GATEWAY_OIDC_ISSUER`、`LARK_GATEWAY_OIDC_AUDIENCE`、`LARK_GATEWAY_OIDC_CLIENT_ID`、`LARK_GATEWAY_ADMINS` 和 `LARK_GATEWAY_ENCRYPTION_KEY`。本地默认入口为 `http://localhost:8080/lark-gateway/`。其余环境变量见 [配置定义](internal/gateway/config.go)。

可以单独运行飞书 Go SDK 兼容性测试。它用官方 SDK 调用取 token、发现连接地址和 WebSocket 三个端点，并用本地模拟的飞书服务验证自动取 token、心跳、消息投递和卡片回调响应。

```bash
go test -race -run '^TestFeishuGoSDKCompatibility$' -v ./internal/gateway
```

GitHub Actions 在 PR 和 main 上验证 Go、Web、Helm 和生成文档。推送版本标签如 `v0.1.0` 后，发布流程构建 amd64/arm64 镜像，发布 GHCR 镜像及 Helm OCI chart，并将 chart 附加到 GitHub Release。
