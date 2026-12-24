# 当前服务器补登组件源码快照

本目录保存从生产服务器当前运行目录取得的源码，不包含账号资料、密码、2FA、OAuth令牌或生产私密配置。

当前开发分支已修改工作区选择逻辑，详情见仓库根目录 `WORKSPACE_SELECTION.md`。`DEPLOYED_SOURCE_MANIFEST.json` 保留修改前的生产快照信息。

- `login_engine/`：当前基础登录引擎。
- `profile_login/`：当前零点补登适配器。
- `ops/`：当前统一运维组件源码，包含每日补登。
- `profile_worker/`：容器挂载的补登 worker（如有）。
- `DEPLOYED_SOURCE_MANIFEST.json`：来源版本目录、采集时间和逐文件 SHA-256。

源码按服务器原始内容保存；未修改线上服务或执行部署。运行环境与私密配置需由部署者另行提供。
