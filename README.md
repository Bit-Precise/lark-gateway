# lark-gateway

lark-gateway 为每个飞书自建应用维护一条上游 WebSocket。消费者共享飞书 App ID，各自使用网关签发的 App Secret。网关按消费者的事件订阅、飞书 scopes 和回包授权分发消息，再按 method 和 path 授权业务 OpenAPI 请求。管理控制台使用 OIDC 和 shadcn/ui。

网关管理 API 的前缀为 `/lark-gateway/api/v1`，例如 `GET /lark-gateway/api/v1/me`。

更新消费者配置和软删除消费者均要求全局管理员权限。消费者成员按角色查看配置和审计、轮换 App Secret 或管理成员。

- [完整 OpenAPI](openapi.yaml) · [普通用户 API](docs/openapi.user.yaml) · [管理员 API](docs/openapi.admin.yaml)
- [代理路由与授权规则](internal/gateway/permissions.go) · [WebSocket 事件规则](internal/gateway/events.go)

## 部署

请在身份提供方注册一个公开客户端，使用 Authorization Code + PKCE，回调地址为 `https://gateway.example.org/lark-gateway/auth/login/callback`。浏览器访问 `GET /lark-gateway/auth/login`，网关返回 302 到身份提供方，请求 `openid profile email` 和网关的 resource。网关在回调换票后用 HttpOnly Cookie 建立控制台会话。向网关签发的 JWT access token 的 `aud` 要与网关配置一致，JWT 头的 `typ` 使用 `at+jwt`，也支持身份提供方的 `typ: Bearer` claim。

若身份提供方使用 `audience` 请求参数，在 Helm 设置 `configuration.oidcAudienceParameter: audience`。若提供方签发的 access JWT 未标明类型，可设置 `configuration.oidcRequireClientID: true`，要求签名声明包含匹配的 `client_id`、`jti` 和与浏览器 client ID 不同的 API audience。

控制台退出会撤销网关会话。如果 IdP 公布 `end_session_endpoint`，浏览器会继续前往 IdP 退出。请在 OIDC 客户端注册退出后的返回地址 `https://gateway.example.org/lark-gateway/`。

创建网关自己的数据库加密密钥。管理员在控制台注册飞书应用时直接填写应用的 App Secret。

```bash
kubectl create namespace lark-gateway
kubectl -n lark-gateway create secret generic lark-gateway-encryption \
  --from-literal=encryption-key="$(openssl rand -base64 32)"
```

准备一个 PostgreSQL 数据库和能在其中创建表的应用用户。将连接 URL 存入 `lark-gateway-postgres` Secret 的 `uri` 键。使用私有 CA 或 CloudNativePG 的集群 CA 时，设置 `database.caSecret` 可挂载 `ca.crt` 并启用主机名验证。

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
database:
  existingSecret: lark-gateway-postgres
  key: uri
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

Chart 使用单副本和 `Recreate` 策略。网关在 PostgreSQL 中保存应用、消费者凭据、成员关系和审计。启动时自动建表，并通过 PostgreSQL 会话锁确保同一 schema 同时由一个实例使用。升级会重建 WebSocket 连接。备份数据库时保留对应的加密密钥。入口代理应支持 WebSocket 升级和流式响应，保留根域名下的 `/callback/ws/endpoint`、`/ws/v2` 和 `/open-apis/`，并在访问日志中省略握手票据。配置 `trustedProxies` 后，网关仅信任由这些代理传入的客户端地址链。

## 接入

1. 在飞书开放平台启用长连接订阅，发布应用的事件、回调和 scopes。网关为每个注册应用向飞书发起长连接。
2. 在控制台注册应用，创建消费者，勾选飞书 scopes 和事件，按昵称或邮箱搜索初始维护者。同一应用只有一个未删除的消费者可开启 `allow_websocket_response`。
3. 将飞书 App ID、消费者的 App Secret 和网关域名配置为 botmux 的 `larkAppId`、`larkAppSecret` 和 `openApiBaseUrl`。同一进程中并用多个消费者时，为每个身份配置独立的 SDK token 缓存。
4. 消费者按订阅接收飞书事件。网关校验消费者的 ACK 和同步回调响应后，只将回包发给飞书。

全局管理员可在消费者配置中启用「限制可访问的指定群聊」，按群名或 `chat_id` 搜索并勾选该机器人已加入的群。群聊候选使用 `GET /lark-gateway/api/v1/admin/apps/{appId}/chats`，支持 `query`、`page` 和 `page_size`。消费者配置 API 使用 `allowed_chat_ids`，数组启用群聊白名单限制，空数组授权零个群，`null` 沿用原有 scope 授权。非 IM 模块（如云文档、日历、任务、通讯录等）及单聊继续按原有 scope 校验；涉及群聊、话题或消息的 IM 接口须归属名单内的群聊（包含群列表与群搜索过滤、群详情与子资源、按群或话题查历史与发消息、按消息 ID 查询/回复/下载媒体资源与浏览文件夹等）。校验消息与话题归属时，网关使用应用的群详情权限（如 `im:chat:read`）确认会话类型。消费者查群列表和搜索群时，`page_token` 表示过滤后已返回的群数量。消息历史继续使用飞书的 `page_token`，每页都校验消息所属群。

创建 CoT 消息、写入 CoT 事件和结束 CoT 写入都需要 `im:message` 或 `im:message:send_as_bot`。启用群白名单后，创建时检查目标会话和可选的原消息，写入和结束时检查 CoT 消息所在会话。群聊必须在名单内，单聊沿用 scope 授权。

启用白名单时，WebSocket 对 `im.message.receive_v1` 的群聊消息、群配置修改、群解散、机器人进出群、用户进出群及撤销拉用户进群检查 `allowed_chat_ids`。消息撤回事件按事件提供的会话 ID 检查名单。新增和删除表情回复先从缓存解析消息所属会话及会话类型，缓存缺失时通过有界后台队列限时查询飞书，后续事件可以先处理。群聊表情按投递时的白名单过滤，已确认的单聊表情按订阅和 scope 投递。队列满或归属无法确认时，启用白名单的消费者会跳过该事件。事件投递仍要求匹配 `event_types` 和 `scopes`，WebSocket 回包须关闭。删除名单中的群会同时收回该群的请求和实时事件访问。消费者审计按记录的群归属过滤，读取原始事件时也会按当前白名单复核。

更新事件订阅、scope、WebSocket 回包开关或群白名单时，现有 WebSocket 继续使用。已经获准入队的事件继续发送，之后入队的事件按新配置鉴权。旧配置下未处理的回包失效。停用、删除消费者或轮换密钥时关闭连接。

管理控制台和消费者配置 API 支持 `allowed_chat_rules`。网关收到 `im.chat.member.bot.added_v1` 后，按 `event.chat_id` 查询该群的机器人列表，再评估同一应用下启用白名单的消费者。条件 `bot_member_open_ids` + `contains` 匹配飞书返回的机器人 Open ID。每条规则的所有条件均须满足，匹配任意一条启用规则即去重追加群 ID。纯追加保持消费者 WebSocket 在线。规则停用后，已追加的群仍可在配置中手动移除。飞书应用须订阅机器人进群事件，并具备群机器人列表读取权限，例如 `im:chat.members:read`。规则任务在后台写入一次，事件投递和回包独立进行。入群事件按处理时的白名单判断投递，规则提交后该群的后续事件可按新名单投递。队列已满或写入失败时，网关记录错误，该次入群可能需要手动授权。尚未写入的任务可能在网关退出时丢失。

群类型，以及 `message_id`、`thread_id` 到 `chat_id` 的归属，按飞书应用和凭据版本存入本地缓存，有效期为 1 小时。收到飞书消息或成功查询消息时可填充缓存。命中缓存可省去群归属预检的飞书请求，每次请求仍按消费者当前的群白名单校验。

消费者设置中的「Mock 写操作」（`mock_writes`，默认关闭）可以模拟发送消息 `POST /open-apis/im/v1/messages`、回复消息 `POST /open-apis/im/v1/messages/{message_id}/reply` 和更新卡片 `PATCH /open-apis/im/v1/messages/{message_id}`。开启后，有效消费者凭据调用这三个接口时，网关在本地返回 HTTP 200，响应体包含 `code`、`msg` 和 `data`，其中 `code` 为 `0`。发送和回复返回 `om_mock_` 开头的模拟消息 ID，更新卡片返回空 `data`。请求审计结果为 `mocked`。

网关按 HTTP 方法、路径模板和消费者 scopes 授权，再携带真实应用的 tenant token 流式转发原始请求与响应。权限表优先采用飞书官方 CLI 目录声明的身份和操作 scopes，其余路由由飞书公开文档补充。`scopes` 满足任意一项即可，声明了 `requiredScopes` 的接口须同时满足该列表中的全部权限。字段权限取自飞书文档和 CLI 字段注解，由网关依据真实应用和消费者的 scopes 检查。资料未明确规定权限的业务请求在消费者凭据认证后透传，由飞书执行原生权限校验。凭据和应用授权接口由网关保留，仅支持用户身份的业务路由返回 403。[路由权限表](internal/gateway/feishu_permissions.json) · [飞书 CLI 目录](https://github.com/larksuite/cli/tree/ed1250820a5838b150a94488a8ecde50a0bdf009/internal/registry/catalog)

本次同步后，`/open-apis/drive/v1/user/{subscription,remove_subscription,subscription_status}` 对应的消费者 scope 为 `docs:document.comment:read`。读取单封或批量读取邮件时，同时需要 `mail:user_mailbox.message:readonly` 以及邮件主题、地址和正文的读取权限。

WebSocket 按消费者订阅的事件类型和 scopes 授权投递。网关按消费者 scopes 省略无权读取的字段，全字段获授权时按原帧转发。生成器读取飞书 CLI 的 `event list --json` 快照，核对事件类型、应用身份和回调类型，并补充公开文档未收录的事件。已有公开文档的事件使用原始帧的订阅 scope 和字段权限，另有画板更新和任务变更等由 CLI 目录补充的事件。仅支持用户身份的订阅会被排除。按资源订阅的事件仍需按飞书要求完成资源订阅。[网关事件权限表](internal/gateway/feishu_events.json) · [飞书 CLI 事件目录](https://github.com/larksuite/cli/blob/ed1250820a5838b150a94488a8ecde50a0bdf009/cmd/event/testdata/golden/list_json.golden)

运行 `python3 scripts/build-feishu-permissions.py --cache /tmp/lark-gateway-feishu-docs` 更新两份权限表。脚本从 `CLI_REVISION` 指定的提交读取 manifest，校验各服务文件的 SHA-256。生成结果保留官方来源及排除原因。应用内嵌该快照，部署后使用随构建发布的规则。

事件目录的 `field_paths` 来自该事件的官方字段权限说明及 JSON 示例。例如 `$.event.message.mentions[].id.user_id` 指向每个被提及成员的用户 ID，规则要求 `contact:user.employee_id:readonly`。缺少明确字段权限说明时，字段原样投递。飞书返回但目录未收录的事件仍可供消费者订阅。[事件权限表](internal/gateway/feishu_events.json)

更新权限时，按目录里的 `source` 对照飞书事件文档检查字段位置、数组层级和 scope，再核对官方 `lark-cli` 目录中的事件类型、订阅身份和 OpenAPI 路由。审阅生成的差异后运行 Go 测试，分别验证有字段权限时的原帧转发、缺字段权限时的裁剪和缺订阅权限时的拒绝。

消费者表单读取飞书应用的权限和订阅。读取应用详情或版本信息可能需要 `application:application:self_manage`。当订阅详情缺失时，事件候选会使用网关支持的类型。

## 本地开发与发布

```bash
npm ci --prefix web
npm run build --prefix web
LARK_GATEWAY_TEST_DATABASE_URL='postgres://postgres:gateway-test@localhost:5432/postgres?sslmode=disable' go test -race ./...
go run ./cmd/lark-gateway
```

前端的 API 路径、请求和响应类型由 `openapi.yaml` 生成。更新规范后运行 `npm --prefix web run generate:api`。CI 和发布流程会检查生成文件与规范是否一致。

启动时配置 `LARK_GATEWAY_DATABASE_URL`、`LARK_GATEWAY_OIDC_ISSUER`、`LARK_GATEWAY_OIDC_AUDIENCE`、`LARK_GATEWAY_OIDC_CLIENT_ID`、`LARK_GATEWAY_ADMINS` 和 `LARK_GATEWAY_ENCRYPTION_KEY`。本地默认入口为 `http://localhost:8080/lark-gateway/`。其余环境变量见 [配置定义](internal/gateway/config.go)。集成测试在 `LARK_GATEWAY_TEST_DATABASE_URL` 指定的测试库中使用独立 schema。

可以单独运行飞书 Go SDK 兼容性测试。它用官方 SDK 调用取 token、发现连接地址和 WebSocket 三个端点，并用本地模拟的飞书服务验证自动取 token、心跳、消息投递和卡片回调响应。

```bash
go test -race -run '^TestFeishuGoSDKCompatibility$' -v ./internal/gateway
```

GitHub Actions 在 PR 和 main 上验证 Go、Web、Helm 和生成文档。推送版本标签如 `v0.1.0` 后，发布流程构建 amd64/arm64 镜像，发布 GHCR 镜像及 Helm OCI chart，并将 chart 附加到 GitHub Release。
