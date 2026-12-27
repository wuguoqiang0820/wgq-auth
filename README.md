# @wgq/dsh-auth

DeepSeek Harness (DSH) 统一凭据与鉴权中心（零运行时外部依赖、零启动开销）：**通过 DSH 官方账号登录进入设置与授权，所有托管账号密码经强加密后同步保存在您的 GitHub 私有仓库中**。

## 核心能力

- **DSH 账号统一登录鉴权**：
  - 直接复用 DSH 官方账号体系（`@deepseek-ai/dsh-deepseek-account` / `ctx.accountSignIn`），无需再维护独立本地主密码登录墙；
  - 实时监听 DSH 账号退出登录 / 会话过期 / 切换账号事件，立即清零内存密钥并撤销跨插件授权；
  - 本机缓存的 GitHub Token 与仓库加密口令使用与当前 DSH 账号绑定的 `HKDF-SHA256 + AES-256-GCM` 密文封装，跨 DSH 账号完全隔离。
- **GitHub 私有仓库强加密存储（Magpie 风格配置）**：
  - 面板内直接配置 GitHub 私有仓库（支持 `github://owner/repo`、`owner/repo` 及 HTTPS URL）、GitHub Personal Access Token（PAT）与仓库强加密口令，支持一键检测权限、**一键创建私有仓库**、代理与自定义 API 地址；
  - **强加密算法（v2 信封）**：`scrypt (N=65536, r=8, p=1)` 抗暴力破解密钥派生 + `HKDF-SHA256` 域分离 + `AES-256-GCM`（每次写入全新随机 96-bit IV + 完整头部 AAD 完整性校验），所有主机地址、用户名、密码与私钥均只以密文落盘和上传；
  - **强制私库安全门禁**：每次检测、拉取和推送都会实时校验目标仓库 `private === true`，硬拦截公开仓库（Public Repo）；
  - 支持修改后自动加密推送、进入面板自动拉取、乐观 SHA 冲突检测与按条目时间戳智能合并（含删除墓碑同步）。
- **跨电脑 DSH 环境一键恢复（插件清单 + 配置 + API Key `refs`）**：
  - 在同一私有仓库中按职责分片强加密存储 `dsh-plugins.enc.json`（自动将本机 `link:` 插件解析为便携 Git URL + 锁定 Commit SHA + 子目录，支持 npm 包）与 `dsh-config.enc.json`（`profiles/*/cordis.patch.yml`、`settings.yaml` 及 `.credentials.yaml` 中的 API Key `refs`——严格排除本机 DSH 登录态/设备 ID 与 Orca 本机路径）；
  - 新机仅需运行一行引导命令安装 `@wgq/dsh-auth`、登录 DSH 账号并连接私库，即可进行 **Dry-Run 差异预览 → 自动快照备份 → 按模块一键恢复 → 随时一键回滚**。
- **旧版 v1 凭据库平滑迁移**：
  - 若本机存在早期主密码版 `~/.dsh-auth/vault.enc.json`，可在「安全与审计」中一次性输入旧主密码解密并合并迁移到新的 DSH 账号 + GitHub 私有仓库。
- **多 SSH 云服务器簿 & 多通用账号库**：
  - 托管多台云服务器（密码、加密私钥 PEM、本地私钥路径、私钥口令、Sudo 密码、SSH Agent），支持一键连通性测试与导入 `~/.ssh/config`；
  - 托管任意多个专属服务账号与 `generic` 通用账号，按字段满足规则供消费插件选用。
- **零耦合 Cordis 服务注入 (`wgqAuth` v1)**：
  - 通过 `ctx.provide('wgqAuth', service)` 暴露稳定契约（v1），兼容 `@wgq/dsh-rustdesk`、`dsh-frpdeck` 等消费插件；
  - 浏览器端永不返回明文密码/私钥/Token/口令；默认拦截 `origin: 'agent'` 的机密解析请求；全操作写入脱敏审计日志。

## 安装到 DSH Web Profile

```bash
dsh plugin --profile web add link:/home/wuguoqiang/orca/projects/wgq-auth
```

## 测试与 UI 校验

```bash
npm run lint:ui
npm test
```
