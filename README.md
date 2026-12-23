# MCPAssistant

基于 `chuli1122/backwire`（MIT）封装的**多用户 OAuth 2.1 + 远程本地文件/Shell MCP Hub**，让网页版 **Gemini** 和 **ChatGPT** 安全操作各自电脑上的本地文件与终端。

## 架构特点
- **公网只用 443 端口**：AI 访问 VPS 走 Streamable HTTP（`/mcp`）+ OAuth 2.1（`/.well-known/oauth-*`、`/oauth/*`）；本地电脑主动出站连 VPS 走加密 WebSocket（`wss://.../ws/terminal`）。
- **独立 Docker 容器解耦**：不修改原有代理的 `compose.yaml`，仅作为外部网络接入并在 Nginx 中 `include mcp.conf.inc`（使用动态 DNS 解析，停掉 `mcp-hub` 也不会影响原有 Nginx）。
- **严格多用户隔离**：每个用户有独立的 OAuth 账号密码与设备白名单，互相不可见、不可跨设备调用。
- **SQLite 持久化**：重启容器不丢 OAuth 登录态；`data/users.json` 支持修改后热重载。

## 常用运维命令（在 VPS `/opt/mcp-assistant` 目录执行）

```bash
# 添加新用户（自动生成密码与设备 Token，立即生效）
docker exec -it mcp-hub python hub/manage_users.py add-user alice --device alice-pc

# 为已有用户新增设备（如第二台电脑）
docker exec -it mcp-hub python hub/manage_users.py add-device alice alice-ubuntu

# 查看所有用户
docker exec -it mcp-hub python hub/manage_users.py list-users

# 吊销/删除用户（立即失效）
docker exec -it mcp-hub python hub/manage_users.py remove-user alice
```
