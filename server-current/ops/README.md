# Sub2API Ops 统一运维与双层回溯系统

将生产节点 `154.40.41.190`（已从旧机 `156.238.230.146` 与外部机器人机 `199.102.218.200` 统一迁移并同机部署）的 6 套 Sub2API 自动化运维服务与 QQ 推送/群聊机器人（SnowLuma + AstrBot「小肥鱼」）插件/配置整合在同一 Git 单仓中，配合**版本软链原子发布/回滚**与**线上变更 Git 账本**，实现代码与线上状态双层可回溯。

## 目录结构

- `common/` — 公共基础库（原子 JSON/JSONL 读写、敏感字段脱敏、只读 PostgreSQL、OneBot QQ 群锁定推送、代理四档软上限容量算法、隔离分组过滤、OpenCode 隔离运行器、Git 变更账本）
- `services/`
  - `health_check/` — 每小时只读健康巡检与分组低水位告警（`sub2api-ai-check.timer`）
  - `error_watch/` — 每分钟错误突发监测与多维证据 AI 深度根因分析（模型白名单缺口、分组池状态、代理健康、容器状态、诊断日志）、重点分组可用账号低水位告警，以及重点账号专项 1 分钟实时监控（动态匹配全部 Business 账号与 `焚诀` `#2041` 及其底层 `siwc-gateway` 池，401/崩溃/降智/限流/网关不可达即时 QQ 告警与恢复通知；检测到带本地重登凭据的 Business OAuth 401 掉号时自动触发 `sub2api-vip-relogin.service` 即时补登或在全量补登运行中写入优先插队队列）（`sub2api-error-watch.timer`）
  - `balance_watch/` — 每 5 分钟上游账号余额、倍率与上游报错监测（`sub2api-balance-watch.timer`）
  - `bandwidth_watch/` — 每分钟公网带宽饱和持续监测与当前并发播报（`sub2api-bandwidth-watch.timer`）
  - `proxy_watchdog/` — 每分钟两阶段代理探活（以 OpenAI 连接延迟为准）、四档软上限均衡迁移与 AI 仲裁、首字超 20s 异常播报及单账号/单代理 60 分钟 3 次触发自动换代理（方法 A 直接切换，不阻塞等待空闲）（`sub2api-proxy-watchdog.timer`，已接入变更账本）
  - `daily_relogin/` — 滚动 2 小时（整轮全部可执行账号跑完后再冷却 2 小时）OpenAI OAuth `v2_inplace` 双并发自动补登（支持 Business 401 优先插队队列实时抢占及 `--vip-queue-only` 独立快车道）、隔离分组（`已封号` / `free分组`）残留代理自动清理、确认封号与 Free 账号归档暂停调度、活跃账号上游模型白名单自动同步巡检及 QQ 战报（`sub2api-daily-relogin.timer`、`sub2api-vip-relogin.service`，已接入变更账本）
- `bots/astrbot/` — 同机部署于 `154.40.41.190:/root/qq-deepseek-bot/` 的小肥鱼 `docker-compose.yml`（全端口仅绑定 `127.0.0.1`、CPU/内存限额、`local/snowluma:v2.4.2` 本地镜像与 AstrBot v4.30+ `127.0.0.1:6180:6185`）、脱敏配置模板 `cmd_config.example.json`（默认模型 `gpt-6.1-terra`、群白名单锁定 `1108970818`）、`onebot.example.json`、`.env.example` 及群聊历史插件 `astrbot_plugin_onebot_group_history`
- `scripts/`
  - `deploy_156.py` — 打包推送新版本至 `/opt/sub2api-ops/releases/<时间>-<git_sha>`，校验通过后原子切换 `current` 软链
  - `rollback_156.py` — 秒级切回上一个 release 版本并重载 systemd
  - `deploy_199.py` — 备份并同步 AstrBot 插件至 QQ 机器人节点（当前同机 `154.40.41.190`）
  - `ops_restore.py` — 查看线上变更账本（`list` / `show`）并按 `change_id` 还原被迁移代理、移入隔离分组的账号（`banned_quarantine` / `free_quarantine`）或历史误删账号记录（`banned_delete` / `free_delete`）
- `config/` — 统一凭据模板 `secrets.example.env`（`QQ_ONEBOT_URL=http://127.0.0.1:3000/send_group_msg`；服务器真实凭据统一存 `/etc/sub2api-ops/secrets.env`，权限 `0600`，永不入库）
- `systemd/` — 全部 6 组统一服务与定时器定义
- `tests/` — 离线单元测试与安全红线校验

## 双层回溯机制

### 1. 代码与配置发版回滚（Releases + Symlink）
```bash
# 发布新版本到生产主机（自动运行 py_compile 与单元测试，通过后原子切换 current）
python scripts/deploy_156.py --host 154.40.41.190 --reload-systemd

# 一键回滚到上一版本
python scripts/rollback_156.py --host 154.40.41.190

# 同步 AstrBot 群聊历史插件
python scripts/deploy_199.py --host 154.40.41.190 --restart
```

### 2. QQ 机器人（SnowLuma + AstrBot）本地访问与运维说明
- `snowluma` 使用本地构建镜像 `local/snowluma:v2.4.2`（基于 `Stlara-F/snowluma-docker-framework` + SHA256 校验后的官方 `TomyJan/SnowLuma` `v2.4.2` `linux-x64-lite.tar.gz`，不依赖已下线的第三方 Docker Hub 镜像）。
- 所有机器人与管理端口（`3000`、`3001`、`5099`、`6081`、`6180`、`6199`）均收紧为仅本机 `127.0.0.1` 监听，不暴露公网。
- 如需本地打开 WebUI 或 noVNC，先建立 SSH 隧道后访问本机对应端口：
```bash
ssh -L 5099:127.0.0.1:5099 -L 6180:127.0.0.1:6180 -L 6081:127.0.0.1:6081 root@154.40.41.190
```
- 修改 SnowLuma 配置后如需热重载且不掉 QQ 登录态，可执行：
```bash
docker exec snowluma supervisorctl -c /etc/supervisord.conf restart snowluma
```

### 3. 线上数据变更账本（类似 git log / git revert）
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
