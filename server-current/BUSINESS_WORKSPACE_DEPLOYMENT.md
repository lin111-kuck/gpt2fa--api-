# Business 工作区选择：生产部署记录

部署源码：`f505e3c7c587d04a68acdb5dd2747db8704e5e16`，来自 `codex/prefer-business-workspace`。

## 已替换的入口

| 组件 | 源码 | 运行入口 |
| --- | --- | --- |
| 基础协议登录 | `login_engine/protocol_login.py` | `/opt/sub2api-login/current/protocol_login.py` |
| Profile 补登 | `profile_login/protocol_login.py` | `/opt/sub2api-profile-login/current/protocol_login.py` |
| 后台 Worker | `profile_worker/openai_oauth_reauth_worker.py` | `sub2api:/app/profile-worker/openai_oauth_reauth_worker.py` |

基础登录和 Profile 分别从各自当前生产版本复制为新 release，仅覆盖协议模块及对应测试。两个 `current` 链接已指向 `releases/business-workspace-f505e3c`。

Worker 镜像 `sub2api:2.32.2-toolprov-business-f505e3c` 在原运行镜像上仅新增 Worker 模块及对应测试。Compose 仅变更 `sub2api` 服务的镜像引用，部署使用 `--no-deps`。镜像引用已持久保存，容器重建后仍使用新引擎。

服务器当前 Ops 版本、账号配置、分组、代理分配及并发设置均保留。

## 验证结果

- 生产 Python 环境离线测试：基础协议 47 项、Profile 协议 50 项、Worker 36 项，全部通过。
- 隔离容器核验 Worker 导入及个人／Business 工作区选择，通过。
- 三个运行模块的 SHA-256 与部署源版本一致。
- Profile 服务和主 API 健康检查返回 HTTP 200；新容器为 healthy，后台 Worker 进程运行。
- 切换前确认认证队列无活动任务、Profile 无活动请求、路由锁无人持有。
- 此次部署未发起账号实登。

### 部署前已有问题

`sub2api-login.service` 的旧基础 HTTP 适配器在部署前已因 `relogin.json` 中部分接码 URL 无法通过 `Config.validate()` 而反复重启，8766 端口不可用。部署后该配置问题仍存在，配置原样保留。

Profile 补登服务（8767）、主 API（8080）及后台 Worker 运行正常。基础协议模块已更新并通过测试，但旧 HTTP 适配器需要单独处理接码 URL 配置兼容问题。

## 备份与回滚

服务器备份目录：`/var/backups/sub2api-login/business-workspace-f505e3c/`。

备份包含原 `current` 目标、原 Worker 文件、原 Compose 文件、测试日志、部署清单、核验结果及 `rollback.py`。旧 release 和旧镜像均保留。

需要回滚时，先等待认证任务结束，再由服务器管理员执行：

```sh
python3 /var/backups/sub2api-login/business-workspace-f505e3c/rollback.py
```

回滚会恢复原链接及 Compose 镜像引用，重启登录服务并重建 `sub2api` 容器。备份含生产配置，仅存放于服务器受限目录，不属于 Git 仓库。
