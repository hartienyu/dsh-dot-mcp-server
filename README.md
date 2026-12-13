# dsh-dot-mcp-server

一个零第三方依赖的 **OpenAI MCP + MCP Events** 自建中继服务端（仅需 Node.js >= 22）：把你的个人 **OpenAI Dot** 包装成标准 REST HTTP 任务队列，供 **[`dsh-dot-bridge`](https://github.com/hartienyu/dsh-dot-bridge)**（DeepSeek Harness 插件）以及任意 HTTP 客户端（`curl`、Python、Cursor、Claude Code、机器人等）调用。

> **核心优势**：
> - **反向唤醒、零审批**：通过官方 **MCP Events（`job.created`）** 签名 Webhook 主动唤醒云端 Dot 自动领单与写回。
> - **免开 ChatGPT 桌面版、不依赖 Gmail / Slack**：全程标准 HTTPS + JSON。
> - **不走 Codex 限额**：实测走 Dot 云端原生子代理（不在提示词中调用外部 Codex CLI）不扣减 Codex 5 小时 / 周限额。
> - **零第三方依赖**：仅依赖 Node.js 22 内置模块，支持直接运行或 Docker 一键部署。

---

## 工作原理

```text
任意调用端 (dsh-dot-bridge / curl / Python / Cursor)
      │  REST API: POST /api/jobs + GET /api/jobs/:id?wait=1
      │  鉴权: Authorization: Bearer <ADMIN_TOKEN>
      ▼
┌───────────────────────────────────────────────┐
│         dsh-dot-mcp-server（本仓库）           │
│  左面：HTTP 任务队列（鉴权 + 分段长轮询）        │
│  右面：MCP Server + job.created Webhook 推送   │
└───────────────────────────────────────────────┘
      ▲  Dot 主动连入：收到 job.created → 调 claim_job / complete_job
      │
  个人 OpenAI Dot（云端原生子代理，gpt-6.3-astra / ultra）
```

---

## 前置条件

### 1. ChatGPT 账号侧
- 账号已开通 **个人 Dot（Dots）** 功能。
- 工作区 / 账号允许添加 **自定义远程 MCP 插件（Plugins / Custom MCP）**（已在 ChatGPT Business 实测通过）。
- 支持 **MCP Events（Event monitoring）**，用于让 Dot 订阅 `job.created`。
- 账号在 Dot 内具备目标模型权限（例如 `gpt-6.3-astra` / `ultra`）。

### 2. 部署侧
- **Node.js >= 22**（或 Docker）。
- 一个**公网可达的合法 HTTPS 地址**供 OpenAI 连接你的 `/mcp`（VPS + Caddy/Nginx，或本机 + `cloudflared` / Tailscale Funnel / Railway / Render 均可）。

---

## 快速部署

> **隐私与安全**：每个用户请部署自己的中继实例，不要共用他人中继。

### 方式 A：零服务器本机运行（Node.js + `cloudflared`）

```bash
git clone https://github.com/hartienyu/dsh-dot-mcp-server.git
cd dsh-dot-mcp-server
cp .env.example .env

# 1. 生成随机 ADMIN_TOKEN
node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"

# 2. 启动服务端（Windows PowerShell 可用 $env:ADMIN_TOKEN="..."; node server.js）
ADMIN_TOKEN=替换成你的随机Token PORT=18795 node server.js
```

另开终端映射公网 HTTPS：

```bash
cloudflared tunnel --url http://127.0.0.1:18795
```

> 提示：Quick Tunnel 重启后会换域名，需要让 Dot 重新订阅一次 `job.created`；长期使用建议配置 Cloudflare Named Tunnel 或 VPS + Caddy。

### 方式 B：Docker Compose

```bash
cp .env.example .env   # 编辑并填入随机 ADMIN_TOKEN
docker compose up -d --build
```

### 方式 C：VPS + Caddy 反代

参考 [`Caddyfile.example`](./Caddyfile.example)，建议给公网路径加上随机前缀（例如 `/dot-mcp-<随机串>/*`），降低 `/mcp` 被公网扫描的概率：
- 客户端使用的基地址：`https://your-domain.example.com/dot-mcp-<随机串>`
- 填进 ChatGPT 插件的 MCP URL：`https://your-domain.example.com/dot-mcp-<随机串>/mcp`

---

## 在 ChatGPT 中连接并订阅事件

1. 打开 **ChatGPT → Plugins / Apps → Create / Add custom MCP plugin**：
   - **Name**：`DSH Dot Bridge`（可自定义）
   - **MCP Server URL**：`https://<你的中继公网基地址>/mcp`
   - **Authentication**：`No Auth`（配合随机长路径防扫描）
2. 点击 **Connect**，确认识别出 4 个工具（`list_pending_jobs`、`get_job`、`claim_job`、`complete_job`）与 1 个事件（`job.created`）。
3. 打开你的个人 **Dot**，发送以下订阅提示词：

```text
请帮我开启 DSH Dot Bridge 插件的 job.created 事件监听（Event monitoring，queue="default"）。
之后每当收到 job.created 事件时，请自动按以下流程执行（无需向我逐次确认）：
1. 调用 claim_job(job_id) 获取完整任务、目标 model 与 reasoning_effort。
2. 使用云端原生子代理按请求的 model 和 reasoning_effort 执行任务（严禁调用外部 Codex CLI，除非任务明确要求，否则不连接本地电脑）。
3. 完成后调用 complete_job(job_id, status="completed", result=最终结果, actual_model=实际模型, actual_reasoning_effort=实际推理档位) 写回结果。
```

服务端日志出现 `[mcp-events] verify OK sub=sub_...` 即表示订阅成功。

---

## HTTP API 参考

所有 `/api/*` 接口均需携带请求头 `Authorization: Bearer <ADMIN_TOKEN>`：

- `GET /health`：无需鉴权的探活接口
- `GET /api/status`：返回活跃 Dot 订阅数与最近任务列表
- `POST /api/jobs`：提交任务并立即推送 `job.created` 唤醒 Dot
- `GET /api/jobs/:id?wait=1&timeout=60`：分段长轮询等待任务完成并返回结果

### `curl` 调用示例

```bash
# 1. 提交任务
curl -sS -X POST "https://<你的中继基地址>/api/jobs" \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"task":"计算 2026 * 1213 并简述步骤","model":"gpt-6.3-astra","reasoning_effort":"ultra","mode":"subagent"}'

# 2. 长轮询获取结果
curl -sS "https://<你的中继基地址>/api/jobs/<job_id>?wait=1&timeout=60" \
  -H "Authorization: Bearer $ADMIN_TOKEN"
```

## 配套 DeepSeek Harness 插件

在 DSH 中直接安装配套插件：**[hartienyu/dsh-dot-bridge](https://github.com/hartienyu/dsh-dot-bridge)**（`github:hartienyu/dsh-dot-bridge`），填入你的中继基地址和 `DOT_MCP_ADMIN_TOKEN` 即可在 DSH 对话中使用 `dot_delegate` 和 `dot_status`。

## 本地测试

```bash
npm run check
npm test
```

## License

MIT
