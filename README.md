# dsh-dot-mcp-server 0.2.0

单用户、自托管的任务队列。配套 [DSH Dot Bridge 0.6.0](https://github.com/hartienyu/dsh-dot-bridge) 或自己的 HTTP 客户端。REST 提交 → SQLite 事务 → 签名 `job.created` Webhook → MCP 客户端领单和回写 → REST 查询。无需第三方 npm 依赖。

**与 0.1.x 有破坏性变更：先升级中继，重新认证和订阅，再启用新版插件。** 旧客户端缺少幂等键和领取凭据。仅更新 Git 或 DSH 不会更新远程服务。

这是第三方中继，不是 OpenAI 模型 API。Dot、Event monitoring、自定义 MCP、模型和推理档位是否可用，审批和计费方式，均取决于实际客户端、工作区与服务商。`read_only` 是给执行者的要求，不是沙箱；`actual_model` 等是执行者自报。不要发送凭据或未获准出域的数据。

> **已知限制（2026-12-17 起）**：ChatGPT Plus 等 ChatGPT 订阅账号目前**无法**通过 Dot 云端原生子代理调用 `gpt-6.3-astra`（启动新子代理会报错 `The 'gpt-6.3-astra' model is not supported when using Codex with a ChatGPT account`，所有推理档位均被拒绝）。临时绕过方式：将请求中的 `model` 改为 `gpt-6.2-astra`，或将 `mode` 设为 `direct` 由主 Dot 直接回复。

## 1. 本机验证

Node.js ≥ 22.13（22.19 的 `node:sqlite` 仍有实验性提示）。Windows PowerShell 在仓库根目录运行：

```powershell
node -v
npm run check
npm test
# 可选：确认同级目录是可信的 dsh-dot-bridge 0.6.0 源码后，运行跨仓集成测试
node --test integration/bridge.mjs
```

测试只用临时密钥和本地模拟接收器，不调用模型。新建空目录做静态模式冒烟测试（当前进程临时凭据，每次执行均不同）：

```powershell
$env:HOST='127.0.0.1'; $env:PORT='18795'; $env:MCP_PATH='/mcp'
$env:DATA_DIR=Join-Path $env:TEMP ('dot-test-'+[guid]::NewGuid())
$env:ADMIN_TOKEN=node -e "process.stdout.write(require('crypto').randomBytes(32).toString('hex'))"
$env:MCP_TOKEN=node -e "process.stdout.write(require('crypto').randomBytes(32).toString('hex'))"
node server.js
```

另一个终端访问 `Invoke-RestMethod http://127.0.0.1:18795/health`。应显示 0.2.0；匿名 `/api/status` 与 `/mcp` 应返回 401。测试完按 Ctrl+C，关闭临时终端。正式部署请使用持久密钥和固定目录。

## 2. 配置与部署

1. 按 [AUTH.md](AUTH.md) 配置独立 `ADMIN_TOKEN`（仅给管理客户端和 DSH）与 MCP 身份。支持设置请求头的客户端可选独立 `MCP_TOKEN`。ChatGPT 远程连接选外部 OAuth，移除 `MCP_TOKEN`，设置 `MCP_OAUTH_JSON`。此处只做资源服务器和本地公钥验签，需另备兼容的授权服务器。不要使用 No Auth 或将令牌放入路径。
2. 以 [环境模板](.env.example) 为起点，使用专用、权限受限的 `.env`。`node --env-file=.env server.js` 或 `docker compose up -d --build`（Compose 固定映射回环 18795 和 `./data:/data`）。使用受支持的最新 Node 安全补丁。单实例运行，数据放本地持久卷，不用网络共享盘。
3. 反向代理仅公开 HTTPS MCP 路径和 OAuth 发现路径，保留认证头和挑战。管理路由限可信网络；配置限流、请求大小和长轮询超时，日志过滤请求头、正文和查询参数。生产回调仅接受 `https://connectors.api.openai.com:443`，校验公网 DNS、TLS 与签名挑战，不跟随重定向。不同域名的客户端需先核对官方要求。测试专用 `allowLocalTest` 仅接受代码中的布尔真值。
4. 在支持该功能的工作区连接自定义 MCP，检查 `list_pending_jobs`、`get_job`、`claim_job`、`complete_job` 和 `job.created`。订阅 `queue=default` 或与插件一致的队列，按 `refreshBefore` 续订。用 `GET /api/status` 检查对应队列。回调收到 2xx 仅表示接收事件，非任务完成。当前版本真实 OAuth、Dot 工作区和公网回调需在部署后联调。

**给执行者的约定：**

```text
收到 job.created 后调用 claim_job(job_id)。只在领取成功时执行一次；重复事件、领取失败或响应不明时停止，不凭 get_job 自行执行。
保留 claim_token 和 fencing_token，不交给下游子代理。按工作区规则、任务的 read_only 及审批要求执行；可用 get_job 检查取消状态。
使用 complete_job(job_id, claim_token, fencing_token, status, result) 写回；status 为 completed 或 failed。仅在确知时附 actual_model 和 actual_reasoning_effort。写回响应丢失时只重放完全相同的结果。
```

## 3. REST 契约

除 `GET /health` 探活和 OAuth 发现外，管理 API 均要求 `Authorization: Bearer <ADMIN_TOKEN>`。请求体 JSON，最大 1 MiB。MCP 使用单独身份。所有队列共享同一所有者，队列名不划分权限。

| 路径 | 说明 |
|---|---|
| `GET /api/status` | 活跃订阅、最近任务元数据、Outbox 计数，不含正文或回调 URL |
| `POST /api/jobs` | 必填 `Idempotency-Key`，建议 UUID；201 新建、200 重放返回同一任务当前状态、409 同键参数冲突、400 缺键或参数错误 |
| `GET /api/operations/:key` | 响应丢失时通过原键找回任务；404 时先复查，确需重试须保持相同键、请求体及服务实例 |
| `GET /api/jobs?queue=default&status=pending&limit=20` | 查询任务，最多 100 条 |
| `GET /api/jobs/:id?wait=1&timeout=55` | 查询任务和投递；可选长轮询，最长 300 秒，超时返回当前状态 |
| `POST /api/jobs/:id/cancel` | 取消 pending/claimed，重复取消返回成功；封锁后续写回，已发出的请求或外部推理可能仍在运行 |
| `POST /api/jobs/:id/recover` | 管理员确认旧执行者停止后，提交 `{"fencing_token":1}`（以任务当前值为准）手动恢复过期领取；只回 pending，需人工领单 |

示例（**会创建任务，有订阅时可能产生用量**；在可信终端从密钥管理系统注入 `ADMIN_TOKEN`）：

```powershell
$base='https://relay.example.org'
$op=[guid]::NewGuid().ToString() # 每个新操作只生成一次，发送前持久保存操作 ID
$headers=@{Authorization="Bearer $env:ADMIN_TOKEN"; 'Idempotency-Key'=$op}
$body=@{task='Calculate 13 * 27'; model='gpt-6.3-astra'; reasoning_effort='ultra'; mode='subagent'; read_only=$true} | ConvertTo-Json -Compress
$r=Invoke-RestMethod "$base/api/jobs" -Method Post -Headers $headers -ContentType 'application/json' -Body $body
$r.job.id
Invoke-RestMethod "$base/api/operations/$op" -Headers $headers
```

- 新任务、规范化请求摘要、操作键、对应订阅的投递记录与审计在同一事务提交。`queuedDeliveries=0` 表示创建时没有匹配订阅；之后订阅不会自动补发。按原 ID 人工检查，勿另建任务碰运气。
- 投递按至少一次语义设计，使用稳定 `webhook-id` 去重；网络错误、408/425/429/5xx 指数退避，默认最多 8 次，失败进入 `dead`。中断后自动恢复到期的投递租约。检查 `deliveries`，修复订阅后人工领取仍 pending 的原任务。投递可重复或最终失败，不保证外部推理恰好一次。
- 一次领取仅一个胜者。令牌只在成功领取时返回，库内保留摘要；相同终态写回不重复通知。领取满一小时只开放人工恢复资格，不自动转派；恢复前原领取者仍可写回。恢复后旧凭据失效。终态 `completed/failed/cancelled` 不可覆盖。

## 4. 从 0.1.x 升级与回滚

1. 暂停提交，清点在途任务，停止旧进程。离线备份整个 `DATA_DIR`、版本与配置，保护备份及访问权限。先在隔离副本演练，不要两版同时写入。
2. 用新认证启动。新库 `relay.sqlite` 首次初始化时在事务内导入同目录 v1 `state.json`，保留原文件，不导入旧投递历史或验证缓存；旧订阅禁用，旧任务不自动重发。格式异常时启动报错，检查原文件和备份后重试。已初始化库不会重复导入。
3. 核对任务数量与状态。旧 `claimed` 无新凭据，排查后用 `fencing_token: 0` 恢复或取消。重新授权、订阅、核对队列后启用插件 0.6.0。首次联调只提交一个可控任务。
4. 回滚：停写并完整保留新库（含 WAL/SHM）及配置；用独立目录恢复升级前快照和匹配版本，人工核对升级后新增操作。旧版本缺少强制认证，请保持隔离，不要恢复匿名公网入口。

数据库、旧 JSON 与备份含任务正文和订阅密钥，未做应用层加密，需磁盘加密、专用账户和目录 ACL。任务、幂等键及审计默认持续保留，监控磁盘并规划归档；遗失幂等记录将失去对应重放保护。

[MIT](LICENSE)
