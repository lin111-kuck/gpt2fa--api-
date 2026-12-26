# SIWC 授权试验参考

本目录独立于普通登录/补登引擎，不注册到原来的任务队列，也不更改其入口。

参考版本（2026-12-26 经 GitHub API 核对）：

| 仓库 | 提交 | 本次参考范围 |
| --- | --- | --- |
| [turb-register-public](https://github.com/wangshen233/turb-register-public/tree/1a1d86a34695738213cdfd23bb1c4db049de8377) | `1a1d86a` | `core/codex_oauth.py` 中授权归属、回调 state 和分阶段结果的组织方式 |
| [sentinel-rs](https://github.com/wangshen233/sentinel-rs/tree/f222371c7960be490baf4ab1a2873da900506f2a) | `f222371` | README 的流程边界说明；未引入风控令牌重建、PoW 或指纹伪装实现 |
| [gpt2fa prefer-business-workspace](https://github.com/lin111-kuck/gpt2fa--api-/tree/f505e3c7c587d04a68acdb5dd2747db8704e5e16) | `f505e3c` | 指定工作区优先、SIWC 官方授权 URL、首次同意或安全验证交给浏览器 |

本次为独立编写的编排层，没有复制上述仓库的风控求解代码。

## 变化

1. 对已拥有有效 Codex 凭据的账号，直接让独立 CPA 发起官方 SIWC bind，省去一次普通 Codex 登录。官方页面返回 200 后，可显式启用现有密码/TOTP 适配器完成 SIWC 登录。
2. 使用原代理。不会刷新普通凭据，不会选择 Free 工作区代替指定工作区。
3. 对初始授权 403、429、网络失败、回调错误、资格失败分别记录；初始授权 403 不代表账号封禁或没有 SIWC 资格。
4. 回调必须绑定仍存活的 CPA 会话。检查 HTTPS origin、redirect URI、PKCE S256、nonce、state、direct scope、重复参数和最终账号身份。
5. 普通浏览器授权可通过 `--wait-browser 600` 接入：仅在会话存活时，在私有 `browser-callback.json` 中提供账号 ID 与 callback URL。该文件不得提交 Git。没有浏览器结果时停止，绝不伪造授权完成。
6. 只有原有单号验收 6/6 通过才发布 SIWC 凭据。失败且没有签发或轮换凭据时恢复原开关；发现凭据所有权不明则暂停等待核查。
7. Node 传输解释器通过 `TOSUB2_PYTHON` 显式绑定到试验专用虚拟环境。使用前检查 `curl_cffi`，依赖问题独立记录，不安装到原补登虚拟环境。诊断仅保留固定阶段和 HTTP 状态，不落盘原始响应、密码或 Token。
8. 已通过实际 SIWC URL 检查连接后，临时副本直接配置原代理，不再请求无关的认证首页进行预检，也不轮换代理会话。实际官方授权、密码、2FA 请求的拒绝和安全验证仍照常终止流程。
9. 邮箱验证使用原 `MailboxAPI` 的旧码快照和新码等待逻辑。仅在后台缺少接码地址时，从固定资料库只读补全。邮箱 HTTP 会话与 OAuth Cookie 隔离；验证码通过本次临时目录中的私有文件单次传递，不写日志或 Git。只调用官方邮箱验证接口，不改变原补登配置。
10. 官方同意页只提交服务器实际返回的原生 POST 表单，保留隐藏字段并选择唯一明确的 Continue/Allow 授权按钮。动作必须指向同一官方页面；跨站动作、表单歧义及额外未选择项停止处理。支持页面外及先于表单出现、通过唯一 form ID 关联的按钮；保留官方 agent_name 默认值，使用原生导航请求头。不执行页面脚本，不猜测授权接口。

11. 临时邮箱请求及结构诊断使用原子文件交接。出现未支持的同意表单时，可在同一会话内读取脱敏结构并更新解析器，最多等待 300 秒，不自动重复提交。

## 部署边界

- 独立分支、独立 release 目录、单次 systemd unit、账号级锁。
- 原 `current`、补登服务、代理路由、质量模板、50 账号静置名单和计时不变。
- `pilot.py` 和 `authorize.py` 从本次核验的运行版本复制到独立 release，按 `runtime-manifest.json` 校验 SHA-256；不向原目录写文件。
- 仅允许显式试验账号 #1833。脚本不会自动执行整个 50 账号批次。
- 默认仅有一次普通授权导航；`--password-login` 才调用现有密码/TOTP 适配器。403/429 不会触发密码重放，适配器的 `cloudflareSolver` 和风险重试保持关闭。
- 固定 CPA 镜像 digest，无生产认证目录挂载，无端口对外发布。
- `password_observer.mjs` 只在临时副本中包裹现有函数，记录调用阶段；原工作器源码、库和服务配置不变。

## 校验

运行 `python -m unittest discover -s server-current/siwc_trial -p 'test_*.py' -v`。

服务器上的离线完整流程检查：`python check_runtime_offline.py`。该检查仅替换临时副本中的 HTTP 传输，覆盖密码、TOTP、邮箱接码、原生同意、state 拦截与官方拒绝响应，不发送账号网络请求。

单号实测需要服务器中已有的管理员身份、该账号有效凭据和代理；所有私有数据留在 `/var/lib/sub2api-siwc-pilot-trials/corm-1833-v12`，不进入源码仓库。

## #1833 实测结果

- 使用原代理 429。密码、TOTP、邮箱新验证码及工作区处理曾完整通过。
- 官方代理注册同意页包含 `auth_session_id`、默认 `agent_name` 及通过 `form` 关联的“继续/取消”按钮。现已支持保留这些原生表单字段。
- v11 提交官方同意页后收到 HTTP 500，未取得 SIWC grant，未执行 6/6 质量验收或入池。
- v12 补齐原生导航请求头后，使用新会话复核，在首次导航阶段收到安全验证要求，流程停止。该次尚未提交密码或验证码。
- 最新服务器校验：36 项单元测试、9 个离线完整流程通过。离线测试不代表真实授权成功。
- #1833 已恢复 active、schedulable，原凭据、代理、分组、守护开关、质量计划及 ownership 均与快照一致。
- 普通补登服务 PID、启动时间、源码 SHA-256 和 3 个 current 链接未变化；原固定 50 个账号保持 cancelled、授权尝试次数及静置计时未变化。
- 当前没有 #1833 的 SIWC 生产凭据或残留试验容器，没有启用批量授权。真实入池仍需先完成官方浏览器验证，并取得可验收的 SIWC grant。
