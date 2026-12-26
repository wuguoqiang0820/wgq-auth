# @wgq/dsh-auth

DeepSeek Harness (DSH) 统一加密凭据与主机资产注入中心（零运行时外部依赖、零启动开销）。

## 核心能力

- **主密码登录解锁**：采用 `scrypt` + `AES-256-GCM`（带 AAD 完整性校验）整体加密落盘至 `~/.dsh-auth/vault.enc.json`（`0600`），支持空闲自动锁定、手动锁定、失败限流退避与卸载清零。
- **多 SSH 云服务器簿**：支持托管多台云服务器（密码、加密私钥 PEM、本地私钥路径、私钥口令、Sudo 密码、SSH Agent），支持一键测试连通性（TCP Banner + 主机指纹 + OpenSSH 认证）与只读导入 `~/.ssh/config`。
- **多通用账号库（满足即能选来登录）**：支持托管任意多个专属服务账号与 `generic` 通用账号，消费插件只需声明所需字段（如 `['endpoint', 'username', 'password']`），所有满足条件的条目均可按匹配优先级列出并选用。
- **零耦合 Cordis 服务注入**：通过 `ctx.provide('wgqAuth', service)` 暴露稳定契约（v1），消费插件懒探测 `ctx.get('wgqAuth')`，未安装时自动退回原有手填模式。
- **安全边界**：浏览器端永不返回明文密码/私钥；默认拦截 `origin: 'agent'` 的机密解析请求；每次解析记录脱敏审计日志。

## 安装到 DSH Web Profile

```bash
dsh plugin --profile web add link:/home/wuguoqiang/orca/projects/wgq-auth
```

## 消费插件极简接入示例

```js
const wgqAuth = typeof ctx.get === 'function' ? ctx.get('wgqAuth') : undefined;
if (wgqAuth?.version === 1 && wgqAuth.getStatus().unlocked) {
  const sshHosts = wgqAuth.listSshHosts({ consumer: '@wgq/dsh-rustdesk' });
  const accounts = wgqAuth.listAccounts({
    consumer: '@wgq/dsh-rustdesk',
    service: 'rustdesk',
    requireFields: ['endpoint', 'username', 'password'],
  });
  // 提交时仅在 Host 进程内按 ID 解析机密：
  const ssh = await wgqAuth.resolveSshHost(sshProfileId, {
    consumer: '@wgq/dsh-rustdesk',
    purpose: 'ssh.deploy',
    origin: 'ui',
  });
}
```

## 测试与检查

```bash
npm test
```
