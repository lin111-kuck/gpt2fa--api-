# Sub2API Ops 统一运维与双层回溯系统

将 `156.238.230.146` 的 5 套 Sub2API 自动化运维服务与 `199.102.218.200` 的 AstrBot（小肥鱼）插件/配置整合在同一 Git 单仓中，配合**版本软链原子发布/回滚**与**线上变更 Git 账本**，实现代码与线上状态双层可回溯。

## 目录结构

- `common/` — 公共基础库（原子 JSON/JSONL 读写、敏感字段脱敏、只读 PostgreSQL、OneBot QQ 群锁定推送、OpenCode 隔离运行器、Git 变更账本）
- `services/`
  - `health_check/` — 每小时只读健康巡检（`sub2api-ai-check.timer`）
  - `error_watch/` — 每分钟错误突发监测与多维证据 AI 深度根因分析（模型白名单缺口、分组池状态、代理健康、容器状态、诊断日志）（`sub2api-error-watch.timer`）
  - `balance_watch/` — 每 5 分钟上游账号余额与倍率监测（`sub2api-balance-watch.timer`）
  - `proxy_watchdog/` — 每分钟两阶段代理探活、负载均衡迁移与 AI 仲裁，以及单账号连续 5 次首字超 20s 异常自动停用 5 分钟（到点自动恢复，不换代理）并群广播（`sub2api-proxy-watchdog.timer`，已接入变更账本）
  - `daily_relogin/` — 每日 12:00 CST OpenAI OAuth 自动补登、确认封号与 Free 账号移入对应隔离分组（`已封号` / `free分组`）并暂停调度、活跃账号上游模型白名单自动同步巡检及 QQ 战报（`sub2api-daily-relogin.timer`，已接入变更账本）
- `bots/astrbot/` — `199` 节点小肥鱼 `docker-compose.yml`、脱敏配置模板 `cmd_config.example.json` 及群聊历史插件 `astrbot_plugin_onebot_group_history`
- `scripts/`
  - `deploy_156.py` — 打包推送新版本至 `/opt/sub2api-ops/releases/<时间>-<git_sha>`，校验通过后原子切换 `current` 软链
  - `rollback_156.py` — 秒级切回上一个 release 版本并重载 systemd
  - `deploy_199.py` — 备份并同步 AstrBot 插件至 `199` 节点
  - `ops_restore.py` — 查看线上变更账本（`list` / `show`）并按 `change_id` 还原被迁移代理、移入隔离分组的账号（`banned_quarantine` / `free_quarantine`）或历史误删账号记录（`banned_delete` / `free_delete`）
- `config/` — 统一凭据模板 `secrets.example.env`（服务器真实凭据统一存 `/etc/sub2api-ops/secrets.env`，权限 `0600`，永不入库）
- `systemd/` — 全部 5 组统一服务与定时器定义
- `tests/` — 离线单元测试与安全红线校验

## 双层回溯机制

### 1. 代码与配置发版回滚（Releases + Symlink）
```bash
# 发布新版本到 156（自动运行 py_compile 与单元测试，通过后原子切换 current）
python scripts/deploy_156.py --host 156.238.230.146 --reload-systemd

# 一键回滚到上一版本
python scripts/rollback_156.py --host 156.238.230.146
```

### 2. 线上数据变更账本（类似 git log / git revert）
所有生产写操作（`proxy_watchdog` 自动迁移代理、`daily_relogin` 封号与 Free 账号分组归档）都会同步写入：
- 脱敏 Git 账本：`/var/lib/sub2api-ops-ledger/`（每次变更自动生成一条 `change_id` 与 Git commit，可直接 `git log` / `git show`）
- 敏感完整快照：`/var/lib/sub2api-ops-backups/<change_id>/backup.json`（权限 `0600`，绝不进入 Git）

```bash
# 查看最近变更记录
python3 /opt/sub2api-ops/current/scripts/ops_restore.py list --limit 20

# 查看单笔变更详情
python3 /opt/sub2api-ops/current/scripts/ops_restore.py show <change_id>

# 演练回滚（不改动数据库）
python3 /opt/sub2api-ops/current/scripts/ops_restore.py restore <change_id>

# 执行回滚（通过 Admin API / SQL 恢复原状，并向账本追加一条恢复 commit）
python3 /opt/sub2api-ops/current/scripts/ops_restore.py restore <change_id> --apply
```

## 本地验证

```bash
python -m unittest discover -s tests -p "test_*.py"
```
