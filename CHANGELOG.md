# Changelog

## [v1.0.0] - 2026-12-15

### Added
- 基于 Flask + Gunicorn 的 XOA REST v0 安全代理与零外部依赖 Web 运维控制台
- 应急操作白名单支持：`hard_reboot`（强制重启）、`clean_reboot`（优雅重启）、`start`（开机）
- 企业 LDAP 实名认证门禁与 HttpOnly 会话保护（支持 `uid` / `cn` 登录）
- 高危操作二次校验（强制填写原因、输入目标 IP 或主机名确认、单 VM 15 秒冷却保护）
- XOA 异步任务状态轮询跟踪与本地 `data/audit_log.jsonl` 持久化审计日志
- 飞书群机器人卡片通知抄送（下发结果与异步任务失败告警）
- XOA Token 后台自动巡检续期与 `401` 失效自动重签发自愈（持久化至 `data/xoa_token_state.json`）
- 虚拟机列表关联并展示所属物理机 IP 与主机名，支持按物理机 IP 检索及多 IP 批量定位
- 行内 ICMP Ping 连通性探测
- Docker / Docker Compose 部署编排与脱敏配置模板 `config.example.json`
