# Dot MCP Server｜单用户认证

**接入 ChatGPT 远程 MCP 时选外部 OAuth；仅在客户端能直接设置请求头时使用静态 MCP 令牌。** 管理接口始终使用另一把独立的静态令牌。服务只验证凭据，登录、授权、签发与刷新令牌由外部授权服务器负责。

## 1. 选择配置

Node.js ≥ 22.13，无第三方依赖。`createAuth(options = {})` 同步完成配置校验、导入公钥，配置错误直接抛出。生产环境可调用 `createAuth()` 读取环境变量。

| 参数 | 环境变量 | 约束 |
| --- | --- | --- |
| `adminToken` | `ADMIN_TOKEN` | 必填，仅用于管理请求 |
| `mcpToken` | `MCP_TOKEN` | 静态模式必填，和管理令牌不同；OAuth 模式必须彻底移除该变量，空字符串也算配置 |
| `oauth` | `MCP_OAUTH_JSON` | 参数传对象；环境变量传对应的 JSON 文本。不设置两者即静态模式；程序传 `oauth: null` 显式忽略环境中的 OAuth 配置 |

静态参数取 `options.adminToken ?? process.env.ADMIN_TOKEN` 和 `options.mcpToken ?? process.env.MCP_TOKEN`。每把静态令牌应独立使用密码学随机源生成，例如在受控的密钥初始化流程中各执行一次 `randomBytes(32).toString('base64url')`（`node:crypto`），直接交给密钥管理系统。至少 32 个有效字符，最长 4096 字符，符合 Bearer 令牌字符集。启动检查会拦截空值、常见模板、低字符多样性及重复串；通过检查不等于证明随机性。勿将凭据写进 URL、仓库、应用描述、日志或对话。

## 2. 配置单用户 OAuth 资源服务器

`MCP_OAUTH_JSON` 结构示意，示例地址和公钥占位符须替换。仅从受信任的配置渠道导入对应签发方的签名公钥，使用专属于此 MCP 资源的受众与权限。

```json
{
  "issuer": "https://auth.example.org/tenant",
  "jwks": { "keys": [
    { "kty": "RSA", "kid": "key-1", "alg": "RS256", "use": "sig", "n": "<base64url-public-modulus>", "e": "AQAB" }
  ] },
  "audience": "https://dot.example.org/mcp",
  "resource": "https://dot.example.org/mcp",
  "subject": "<stable-user-id>",
  "scope": "dot:use"
}
```

- `issuer`：授权服务器的规范 HTTPS 标识，与 `iss` 精确相等，尾斜杠有意义。`subject`：唯一允许用户的稳定 `sub`，不要用可变昵称。
- `resource`：客户端访问的规范 HTTPS MCP 地址，含实际路径；与 `issuer` 均排除用户信息、查询串和片段。`audience`：必须是 JWT `aud` 的值或字符串数组中的一项。通常与 `resource` 相同；若授权服务器使用专用 API 标识，须在服务器端将该资源明确映射到此受众。OAuth 请求的 `resource` 参数并不要求令牌内有同名声明；若令牌包含 `resource`，也要匹配。
- `scope`：单个必需权限。令牌的 `scope` 为以空格分隔的字符串，按完整项区分大小写匹配。工具调用与事件访问共享这项权限，授权前应明确二者的数据访问范围。
- `jwks`：本地固定公钥集，非 URL。每把密钥须有唯一 `kid`，RSA 2048–8192 位、指数 65537，若声明 `alg`、`use`、`key_ops` 则分别为 `RS256`、`sig`、`["verify"]`。仅支持带匹配 `kid`、`alg=RS256`、`typ=at+jwt` 或 `application/at+jwt` 的签名访问令牌；ID 令牌、普通 `typ=JWT`、不透明令牌均不适用。验签时只查本地公钥。正常轮换时先导入新旧两把公钥并重启，待旧令牌过期后移除旧公钥并再次重启。
- `iat`、`exp` 必填，`nbf` 可选，均为非负整数 Unix 秒。要求 `iat ≤ 现在 < exp`、`nbf ≤ 现在`，有效期最长 24 小时，建议采用短时令牌并同步时钟。服务本地验证签名，无在线撤销查询；已签发令牌可能一直有效到过期或移除对应公钥。

## 3. 接入 HTTP 与工具

1. 对外使用可信证书的 HTTPS，限制后端直连。代理保留 `Authorization`、`WWW-Authenticate` 和发现路径，屏蔽凭据日志；管理路由额外限制在可信网络。只接受一个 `Authorization: Bearer <token>` 请求头。
2. 路由入口先执行 `if (await auth.handle(req, res, pathname)) return;`。仅 OAuth 模式处理 `/.well-known/oauth-protected-resource` 和带资源路径的变体（如 `/.well-known/oauth-protected-resource/mcp`）。公开 GET/HEAD，其他方法返回 405；其余路径返回 `false` 给主路由处理。
3. 所有 MCP 请求（包括工具发现、调用、事件订阅、读取和重连）逐次执行 `auth.mcp(req)`；失败时返回 HTTP 401 和 `WWW-Authenticate: ${auth.challenge}`。会话或事件 ID 不是凭据。长连接只在调用时验权，应限制持续时间并在重连时重新验证。管理路由单独执行 `auth.admin(req)`，失败时使用独立的静态 Bearer 挑战。
4. OAuth 模式把 `auth.schemes`（`[{ type: 'oauth2', scopes: ['dot:use'] }]`，以实际配置为准）用作每个工具的 `securitySchemes`，按客户端需要同步到 `_meta.securitySchemes`。静态模式返回空数组，建议省略此字段，仍需认证；工具描述本身不执行鉴权。

## 4. ChatGPT 接入与验证边界

1. 在外部授权服务器启用 OAuth 2.1 授权码流程、PKCE S256、授权服务器发现和资源参数处理，配置匹配的受众、权限及访问令牌格式。按客户端支持的方式完成注册，精确登记 ChatGPT 实际显示的回调地址。
2. 在支持远程 MCP 的 ChatGPT 工作区添加 **Dot MCP Server**，填入 `resource` 的完整地址，选择 OAuth。检查匿名 MCP 请求收到 401 挑战，挑战里的 `resource_metadata` 可公开访问，并指向声明正确 `authorization_servers` 和 `scopes_supported` 的资源元数据。
3. 使用配置的唯一账号完成授权，验证工具调用与事件访问；其他账号、错误权限和过期令牌应失败。若当前客户端的事件功能尚未开放，分别验证其可用能力。

离线验证命令：`node --test tests/auth.test.mjs`。测试仅用进程内临时密钥、模拟请求和响应；没有连接公网、真实授权服务器或 ChatGPT。实际回调、注册方式、工作区功能、代理转发和事件订阅兼容性仍需部署后联调。
