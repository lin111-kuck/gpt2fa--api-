# 当前服务器补登组件源码快照

本目录保存从生产服务器当前运行目录取得的源码，不包含账号资料、密码、2FA、OAuth令牌或生产私密配置。

工作区选择功能已合并并部署，详情见仓库根目录 `WORKSPACE_SELECTION.md` 和 [生产部署记录](BUSINESS_WORKSPACE_DEPLOYMENT.md)。`DEPLOYED_SOURCE_MANIFEST.json` 保留修改前的生产快照信息。

- `login_engine/`：当前基础登录引擎。
- `profile_login/`：当前零点补登适配器。
- `ops/`：当前统一运维组件源码，包含每日补登。
- `profile_worker/`：容器内的补登 Worker 源码。
- `DEPLOYED_SOURCE_MANIFEST.json`：来源版本目录、采集时间和逐文件 SHA-256。

目录最初从生产服务器采集，此后登录引擎已加入工作区选择功能。Ops 目录仍为采集时快照；部署时保留服务器现有 Ops 版本。运行环境与私密配置需由部署者另行提供。
