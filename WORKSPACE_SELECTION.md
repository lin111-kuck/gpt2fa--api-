# Team / Business 工作区选择

本地协议登录和服务器补登引擎默认优先选择工作账户。

## 选择规则

1. Profile 登录显式传入 `expected_workspace` 时，按 ID 精确选择；找不到即停止。
   同时使用 Codex 官方登录支持的 `allowed_workspace_id` 授权参数，授权直接回调时也校验返回的账户 ID，防止跳过工作区选择后忽略指定值。
2. 未指定 ID 时，优先选择唯一的团队工作区。根据上游 `kind` 字段识别 `team`、`business`、`enterprise`、`edu`、`organization`、`org`，不根据名称猜测。
3. 只有一个个人工作区时，继续支持个人账户登录。
4. 存在多个团队工作区，或剩余候选无法唯一确定时，返回 `workspace_selection_required`。不会退回个人 Free 工作区，也不会按列表顺序任选。
5. 协议引擎交换令牌后校验选中工作区与 `chatgpt_account_id` 一致；选择团队工作区却返回 `free` 时拒绝接受凭据。

## 修改入口

- 根目录 `protocol_login.py`：基础协议引擎。
- `server-current/login_engine/protocol_login.py`：服务器基础引擎。
- `server-current/profile_login/protocol_login.py`：服务器 Profile 补登引擎，保留显式工作区优先级。
- `server-current/profile_worker/openai_oauth_reauth_worker.py`：邮箱验证码 JSON 返回工作区列表时使用相同的默认选择顺序。

上述目录为独立运行入口，因此分别保留选择逻辑和合成测试。测试覆盖工作区顺序、个人账户后备、多个工作区、未知类型、显式指定、令牌工作区不匹配及意外 Free 套餐。

## 部署说明

已部署源版本 `f505e3c7c587d04a68acdb5dd2747db8704e5e16` 的基础登录、Profile 补登和后台 Worker。部署验证与回滚路径见 [生产部署记录](server-current/BUSINESS_WORKSPACE_DEPLOYMENT.md)。

`server-current/DEPLOYED_SOURCE_MANIFEST.json` 记录修改前的部署快照，仍作为基线保留；其中哈希不是修改文件的当前哈希。

真实账号凭据、接码 URL 和验证令牌均不属于仓库内容。

## 开发阶段验证（历史）

- 服务器 Linux 隔离目录：Profile 协议测试 48 项、基础协议测试 47 项、Worker 测试 36 项，全部通过。
- 本地根目录协议测试：46 项通过；1 项原有的浏览器版本匹配测试失败。在修改前提交上运行该测试也失败，本分支未修改该版本生成逻辑。
- 首轮真实验证因现有补登批次持锁而返回 `busy`。随后按用户允许取消本次全局锁等待的指示，用单账号独立任务执行，检查账号及出口冲突，保持原批次不变。
- 后续真实登录通过密码、TOTP、邮箱验证码；返回套餐为 `free`，认证会话没有提供工作区列表。关闭简化授权路径后结果相同；指定历史 Business 工作区时令牌 ID 不匹配，按 `workspace_mismatch` 拒绝接受。
- 历史已删除记录套餐为 `self_serve_business_prolite`，不能据此将新的 Free 登录结果视为 Business。此次未创建或更新后台账号，未部署生产插件。
- Profile 协议测试新增直接回调限制用例后共 50 项，通过。

## 部署验证

- 生产 Python 环境运行基础协议 47 项、Profile 协议 50 项、Worker 36 项测试，共 133 项全部通过。
- 新 Worker 镜像在隔离容器中通过导入、工作区选择及 SHA-256 核验。
- 切换后基础协议、Profile 协议和容器 Worker 的文件 SHA-256 均与部署源版本一致。
- Profile 服务及主 API 的健康检查均返回 HTTP 200，后台 Worker 已重新启动。
- 旧基础 HTTP 适配器因已有接码 URL 配置校验问题无法启动，该问题部署前已存在；当前配置保留。详见生产部署记录。
