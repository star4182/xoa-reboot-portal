# XOA 虚拟机应急运维台（xoa-reboot-portal）

面向业务运维的轻量级 Web 控制台，用于在虚拟机出现 **OOM 死机 / 内核卡死 / SSH 失联** 时执行 **强制重启 (`hard_reboot`)**、**优雅重启 (`clean_reboot`)** 及对已关机虚拟机执行 **开机 (`start`)**，通过 **企业 LDAP** 实名认证门禁，并将每次执行记录抄送至 **飞书群** 与本地审计日志。

## 核心特性

1. **LDAP 实名认证与会话保护**：
   - 未登录 LDAP 前所有业务 API 均返回 `401` 拒绝访问，支持 `uid` / `cn` 登录。
   - 操作人直接取自服务端已验证的 LDAP Session，防止伪造操作身份。
2. **XOA Token 自动延期与自愈**：
   - 后台守护线程每 6 小时巡检一次 XOA Token 剩余有效期；不足 `token_renew_before_days`（默认 7 天）时自动通过 `/rest/v0/users/{id}/authentication_tokens` 签发新 Token，并持久化到 `data/xoa_token_state.json`。
   - 任意接口遇到 `401` 时自动使用配置的 XOA 账号重新签发 Token 并重试一次。
3. **物理机 IP 展示与反查**：
   - 并发关联 `/rest/v0/hosts`，在列表中展示每台虚拟机所属物理机 IP 及主机名，支持按 **VM IP、主机名、物理机 IP、UUID、标签** 检索，也支持空格/逗号分隔多 IP 批量定位。
4. **防误触与实名审计**：
   - 仅开放白名单电源动作；执行前需填写原因并输入目标虚拟机 IP 或名称进行二次确认；单台 VM 默认 15 秒冷却保护。
   - 操作结果实时跟踪 XOA 异步 Task 状态，持久化记录到 `data/audit_log.jsonl` 并异步抄送至飞书群。
5. **ICMP Ping 探测**：
   - 页面支持一键对虚拟机 IP 发起 2 包 Ping 探测，辅助确认失联与重启恢复情况。

## 目录结构

```text
xoa-reboot-portal/
├── app.py                  # Flask/Gunicorn 后端、XOA 代理、LDAP 认证、飞书通知与 Token 自动续期
├── config.example.json     # 配置文件模板（复制为 config.json 后填写凭据）
├── Dockerfile              # 生产镜像构建文件
├── docker-compose.yml      # Docker Compose 部署编排
├── requirements.txt        # Python 依赖（flask, requests, ldap3）
├── templates/index.html    # Web 控制台页面
└── static/                 # 前端样式与逻辑（零外部 CDN 依赖）
```

## 快速部署（Docker Compose 推荐）

1. 复制配置模板并填写实际凭据（`config.json` 已加入 `.gitignore`，切勿提交到仓库）：

```bash
cp config.example.json config.json
chmod 600 config.json
mkdir -p data
```

2. 启动服务：

```bash
docker compose up -d --build
```

3. 访问控制台：`http://<部署机IP>:8090`

### 本地直接运行（Python）

```bash
pip install -r requirements.txt
cp config.example.json config.json
python app.py
```

## 配置说明（`config.json`）

| 配置项 | 说明 |
| --- | --- |
| `xoa_url` / `xoa_token` | XOA 地址与初始 REST API Token |
| `xoa_username` / `xoa_password` | 用于自动续期及 401 兜底重签 Token 的 XOA 账号 |
| `token_renew_before_days` | 提前几天自动续期（默认 `7`） |
| `allowed_actions` | 允许的动作列表，默认 `["hard_reboot", "clean_reboot", "start"]` |
| `cooldown_seconds` | 单台 VM 操作冷却秒数（默认 `15`） |
| `vm_allow_regex` / `vm_deny_regex` | 可选的 VM 名称允许/禁止正则 |
| `ldap` | LDAP 服务器地址、Bind DN/密码、搜索 Base 与属性映射 |
| `feishu` | 飞书应用 `app_id`、`app_secret` 与目标群 `receive_id`（`chat_id`） |

主要环境变量覆盖：`XOA_URL`、`XOA_TOKEN`、`XOA_USERNAME`、`XOA_PASSWORD`、`LDAP_BIND_PASSWORD`、`FEISHU_APP_ID`、`FEISHU_APP_SECRET`、`FEISHU_RECEIVE_ID`、`PORTAL_SESSION_SECRET`。
