# 零点 OAuth 自动补登

这是现有 Sub2API 补登队列的本地协议适配器。调度、凭据解密、任务租约、失败预算、身份校验和原账号令牌写回仍由后端负责；不新建或批量导入账号。

## 执行顺序

1. `sub2api-nightly-relogin.timer` 在北京时间每天 00:00 唤醒检查。只选择已开启监控和自动补登、具有密码和 TOTP、固定账号代理的错误 OAuth 账号。正常账号、活动任务、冷却中或预算耗尽的账号跳过。
2. 后端复核认证错误并在数据库锁内检查预算。启用 `OPENAI_REAUTH_NIGHTLY_ONLY=1` 后只在北京时间 00:00–00:59 创建自动任务，同一账号每天最多一次。手动操作继续使用原任务机制，不自动恢复耗尽预算。
3. 原生 worker 将内存中的凭据和固定代理交给私有适配器。适配器再次读取账号状态和代理绑定，并与代理轮换使用同一文件锁。当前按串行登录运行，低于总并发 4、同出口 2 的上限。
4. 在同一个认证传输会话内检测真实出口，根据出口国家、IANA 时区和语言配置 Windows / Chrome152 协议环境。TLS、HTTP/2、UA、Client Hints 和 JS 参数使用上传包提供的匹配实现。不会启动真实浏览器，也不会静默直连或改用另一节点。
5. 容量按实际出口合并：其他已占用代理重新检查出口；不可达代理仅可使用已有固定出口记录，缺少可靠信息则停止。计入尚未导入的历史预留，总数不得超过 5。现有账号补登不重复消耗名额。
6. 按实际页面处理密码、绑定的 TOTP、邮箱验证码及指定工作区。缺少邮箱 API 时先查询 jipwo；邮箱读取使用隔离会话，不携带 OpenAI Cookie/Bearer。发送验证码前记录邮箱快照，拒绝旧消息、已使用代码和收件人不符的邮件。
7. 只有实际触发邮箱验证且原邮箱 API 不可用，才进入有状态换绑。先查现有任务；明确 `NOT_ASSIGNED` 且无本地提交记录时才提交一次。提交超时只查询结果，不重复提交。已证实发生在修改前的特定网络错误最多重试一次。手机号验证、安全验证、停用等不触发换绑规避。
8. 仅接受门户确认 `remote_outcome=changed`、`current_email=new_email` 且具有邮箱 URL 的换绑结果。确认后最多重建一次登录会话，仍使用原固定代理。后端要求两个稳定上游身份 ID 均来自令牌声明且与原账号相同，才允许原记录的邮箱变更；账号令牌、登录邮箱配置、任务成功状态和调度事件在同一 SQL 语句中更新。
9. 登录结束复核出口及容量，后端比较原凭据快照并清理缓存。任何校验失败都不写入候选令牌。

## 组件与配置

- `profile_service.py`：私有 NDJSON 服务，默认 `172.19.0.1:8767`，不对公网发布端口。
- `recovery.py`：只在私有目录记录门户分配和防重复提交状态；文件权限 0600。
- `nightly.py --plan`：只读预览；不触发认证、探测或预算恢复。
- `nightly.py`：唤醒后端受预算保护的探测，结果保存为 `nightly-last.json`。
- 三个 `.service/.timer` 文件：服务器 systemd 定时执行，与桌面电脑是否在线无关。

主服务由运维配置以下环境变量：

```text
OPENAI_PROFILE_LOGIN_ENDPOINT=http://172.19.0.1:8767/api/v1/relogin
OPENAI_PROFILE_LOGIN_KEY=<私有随机密钥>
OPENAI_PROFILE_EMAIL_REBIND=1
OPENAI_REAUTH_NIGHTLY_ONLY=1
OPENAI_REAUTH_WORKER_SCRIPT=/app/profile-worker/openai_oauth_reauth_worker.py
```

适配器的 `/etc/sub2api-login/profile.env` 包含 `PROFILE_API_KEY` 和本机后台读取凭据；仅 root 及服务组可读。密码、TOTP、验证码、令牌和完整邮箱 URL 不进入任务日志。保留原 `relogin.json`、历史预留及 `portal-rebind-state.json`，部署时只将确认过的历史记录复制到独立恢复状态文件，不覆盖原文件。

代理轮换服务的 `ExecStart` 应使用：

```text
/usr/bin/flock -x /var/lib/sub2api-login/profile-route.lock <原轮换命令及参数>
```

## 验证与回滚

在具有上传包依赖的 Linux Python 环境中运行：

```sh
python -B -m unittest discover -s tools/ip_profile_login -p 'test_*.py'
python -B -m unittest tools.test_openai_oauth_reauth_worker tools.test_openai_oauth_reauth_engines tools.test_openai_oauth_reauth_runtime_controls tools.test_openai_profile_login
```

后端检查覆盖原任务写回、身份不匹配、CAS、换绑原子写入、夜间时区及每天一次限制。当前错误账号若已耗尽预算，部署检查必须使用 `--plan`，不得为了测试恢复线上预算。

部署应保留旧镜像、Compose、适配器配置、私有状态和数据库备份，使用并行实例承接新请求并等待旧连接排空。回滚时恢复旧镜像及 Compose，停用新增 timer；保留新恢复状态，避免回滚后重复提交已经发生的邮箱换绑。

## 来源

协议实现源自用户提供的 `Sub2API本地登录Linux源码(2).tar.gz`，SHA256：`486608bac97bb42bebff3f759c379000b69d8c17cebc9d5934031556d7f79d4a`。保留其 `login_vendor/SOURCE.md`、`LICENSE`、`TURB_LICENSE` 和原测试。新增集成代码及原协议的扩展遵循 AGPL-3.0-only；上游文件的各自许可见文件头与来源声明。
