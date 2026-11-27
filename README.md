# OpenBaoPluginWebAuthn

OpenBao 认证插件：基于 WebAuthn（FIDO2 / Passkey）的**生物特征识别登录**（指纹 / 人脸 / 掌纹等）。

> 模态不可知设计：服务端不感知、也不应感知生物特征模态（隐私保护）。指纹 / 人脸 / 掌纹的采集与比对由设备端完成（Android `BiometricManager` / `BiometricPrompt`、iOS `LAContext.biometryType`），设备将模态结果封装为标准的 WebAuthn 断言交给本插件校验。服务端只负责：**challenge 生成与防重放、公钥查重、签名校验、counter 防克隆、凭据生命周期管理**。

## 目录结构

```
OpenBaoPluginWebAuthn/
├── main.go              # 插件入口（plugin.ServeMultiplex）
├── backend.go           # Backend 定义 / Factory / AuthRenew / 路径注册 / webauthn 实例重建
├── config.go            # 运行配置与安全默认值（OTP 网关 / token_policies / 算法白名单 / 限流）
├── storage.go           # Storage 接口 + logical.Storage 骨架实现
├── challenge.go         # challenge 生成（CSPRNG）/ 用后即焚 / 配额检查 / SessionData 存储
├── credential.go        # 凭据存储结构 / 公钥查重 / counter 防克隆 / 生命周期
├── webuser.go           # webauthn.User 适配器（凭据列表 → go-webauthn 模型）
├── verifier.go          # Verifier 接口 + COSE 算法注册表（ES256/EdDSA/RS256...）
├── middleware.go        # 限流中间件（内存/Redis token bucket，按 IP+用户+路径）
├── otp.go               # 休眠恢复验证码（防轰炸：每用户每小时上限 + 尝试上限）
├── paths_auth.go        # register/begin · register/finish · login/begin · login/finish
├── paths_credentials.go # credentials 管理（list/revoke/sleep/wake/add）
├── paths_otp.go         # otp/send · otp/verify（休眠恢复）
├── paths_config.go      # config 读写（rp/origins/算法白名单/限流参数/OTP/token_policies）
├── deploy/e2e/main.go   # 端到端验证客户端（模拟 authenticator：注册→登录→签发 token→凭据管理）
└── README.md
```

## 端点

| 路径 | 认证 | 说明 |
|---|---|---|
| `register/begin` | 无 | challenge 配额检查 → 生成并暂存 SessionData，返回 RP 信息 |
| `register/finish` | 无 | challenge 用后即焚 → 算法白名单 → **attestation/clientDataJSON/rpIdHash 完整校验** → 公钥查重 → 保存凭据 active |
| `login/begin` | 无 | challenge 配额检查 → 列出该用户可用凭据（过滤已吊销） |
| `login/finish` | 无 | 验签 → **counter 防克隆** → 状态检查 → 签发 OpenBao Token（entity 自动绑定） |
| `credentials/` (LIST) | 已登录 + `username` | 列出指定用户的凭据及状态 |
| `credentials/revoke` | 已登录 + `username` | 即时吊销（立即不认 + 审计） |
| `credentials/sleep` | 已登录 + `username` | 用户自主休眠（不删除） |
| `credentials/wake` | 已登录 + `username` | OTP 重验后恢复 active |
| `credentials/add/begin` · `add/finish` | 已登录 + `username` | 新增设备（复用注册 + 查重） |
| `otp/send` | 无 | 发送恢复验证码（每用户每小时上限，防轰炸） |
| `otp/verify` | 无 | 校验验证码并恢复休眠凭据 |
| `config` (GET/POST) | 已登录 | 读写配置，修改后自动重建限流器与 webauthn 实例 |

> **已登录端点为何需要显式 `username`**：OpenBao 插件在已认证请求中只能拿到 `req.EntityID`（identity entity 的 UUID），而 identity store 只允许 core API 访问，插件无法反查用户名。由于登录 token 只能通过「用户名 + 该用户 WebAuthn 生物识别凭据」的 `login/finish` 签发，**持有 token 本身就证明调用者是该用户**，因此客户端显式携带 `username` 是安全的（token 即身份）。这也与 OpenBao 生态惯例一致（如 userpass 的用户管理端点同样以路径参数指定用户名）。

## 已实现的部署化能力（相对骨架的增量）

1. **完整 WebAuthn 协议校验**（`github.com/go-webauthn/webauthn v0.18.2`）
   - `register/finish`：解析 attestation object（支持 none/packed 等格式）、校验 `clientDataJSON`（challenge/type/origin）、校验 `rpIdHash`、按 COSE 算法白名单校验公钥、完整验签——全部由 go-webauthn 完成。
   - `login/finish`：`ValidateLogin` 验签 + counter 单调递增防克隆；命中回退判定为克隆凭据直接拒绝。
2. **SessionData 存储**（`challenge.go`）
   - 用 go-webauthn 原生 `SessionData` 代替手写 challenge；`storeSession` 绑定 `username + endpoint` 防交叉使用；`finishChallenge` 用后即焚（无论成败）+ TTL 过期。
3. **OTP 发送网关**（`otp.go` / `paths_otp.go`）
   - `otp_send_mode=log`（默认）：仅日志，调试时响应回显 `debug_code`；`otp_send_mode=smtp`：真实发送（STARTTLS + 可选认证），发送失败立即作废验证码，响应绝不回显验证码。
4. **Identity 映射**（`paths_auth.go`）
   - 登录成功返回 `Auth.Alias{Name: username, MountType: "webauthn"}`，由 OpenBao core **自动创建/复用 identity entity 并绑定 alias**（entity name = 用户名）。
   - ⚠️ **不要**把用户名直接当作 `Auth.EntityID`：那会指向不存在的 entity，导致 token 的 ACL 计算为**空策略**（连 `default` 都不生效，所有请求 403）。
5. **登录 Token 附加策略**（`config.go` / `paths_auth.go` / `paths_config.go`）
   - `token_policies` 配置项：登录 token 的 `policies = ["default"] + token_policies`。用于授权用户自助管理自己的凭据（见下方 ACL 示例）。
6. **ACL 模型**（`paths_config.go`）
   - `config` 端点与 `credentials/*` 端点由 OpenBao core ACL 细粒度控制（插件不做 sudo 检查，与 userpass/token 等官方凭据插件一致）；未带 token 的请求直接拒绝。
7. **真实 OpenBao 2.6.0 端到端验证通过**（见 `deploy/e2e`）

## 编译 / 注册 / 启用（OpenBao 2.6 实测）

```bash
# 0. 要求：Go ≥ 1.26（go-webauthn v0.18.2 要求；本机验证用 go1.27.1）
export PATH=$PATH:/usr/local/go/bin
export GOPROXY=https://goproxy.cn,direct

# 1. 编译
cd OpenBaoPluginWebAuthn
go build -o bin/bao-plugin-auth-webauthn .

# 2. 放入插件目录（文件名必须与插件名一致，OpenBao enable 时按插件名找文件校验 sha256）
cp bin/bao-plugin-auth-webauthn /path/to/plugin_directory/OpenBaoPluginWebAuthn
SHA=$(sha256sum /path/to/plugin_directory/OpenBaoPluginWebAuthn | awk '{print $1}')
bao plugin register -sha256=$SHA auth OpenBaoPluginWebAuthn

# 3. 启用认证引擎（OpenBao 2.x 语法：直接用插件名作 type）
bao auth enable -path=webauthn OpenBaoPluginWebAuthn

# 4. 配置 RP（rp_id / rp_origins 必须与客户端完全一致）
bao write auth/webauthn/config \
  rp_id="login.example.com" \
  rp_origins="https://login.example.com" \
  otp_send_mode="smtp" \
  smtp_host="smtp.example.com" smtp_port=587 \
  smtp_user="noreply@example.com" smtp_password="****" \
  smtp_from="noreply@example.com" \
  token_policies="webauthn-user"
```

> **注意**：替换插件二进制时若报 `Text file busy`，需先 `bao auth disable webauthn`，替换后重新 `register` + `enable`（会清空该 mount 的存储）；`deregister` + `register` 可刷新已注册的 sha256。

## ACL 策略示例（自助管理凭据）

创建策略文件 `webauthn-user.hcl`：

```hcl
# 用户自助管理自己的 WebAuthn 凭据
path "auth/webauthn/credentials/*" {
  capabilities = ["read", "list", "update"]
}
# 查看配置（如 rp_id）供客户端使用
path "auth/webauthn/config" {
  capabilities = ["read"]
}
```

```bash
bao policy write webauthn-user webauthn-user.hcl
bao write auth/webauthn/config token_policies="webauthn-user"
```

> OpenBao 的 `credentials/*` glob 会匹配 `credentials/`（LIST）与 `credentials/revoke` 等子路径；精确路径 `credentials`（无斜杠）默认 deny，无需额外放行。

## 端到端验证（deploy/e2e）

`deploy/e2e` 是一个模拟 authenticator 的验证客户端：内置 ECDSA P-256 密钥对，构造标准 WebAuthn attestation（fmt=none）与 assertion（ES256 DER 签名），完整走通：

```
[1] register/begin → [2] register/finish（attestation 校验通过）
[3] login/begin   → [4] login/finish（签发 token + entity 自动创建）
[5] credentials/ (LIST)（ACL 生效，返回已注册凭据）
```

```bash
cd OpenBaoPluginWebAuthn
go build -o deploy/e2e/e2e ./deploy/e2e
BAO_ADDR=http://127.0.0.1:18200 ./deploy/e2e/e2e
```

输出 `== E2E PASSED ==` 即全链路通过。环境变量：`BAO_ADDR`（默认 `http://127.0.0.1:18200`）、`RP_ORIGIN`（默认 `http://localhost:5173`）、`BAO_TOKEN`（可选，测试环境诊断用）、`E2E_TOKEN_FILE`（可选，把登录 token 写入文件供手工诊断）。

## 安全设计（对应骨架流程图）

1. **全局限流中间件**（`middleware.go`）
   - Token Bucket，键控 = `IP + 用户 + 路径`，超限返回 HTTP 429。
   - 内存实现零依赖；`rate_limit_storage=redis` 时使用 Redis LUA 原子令牌桶（多实例共享）。
2. **challenge 配额检查**（`challenge.go`）
   - 32 字节 CSPRNG 挑战（禁止 `math/rand` / 时间戳）。
   - 每用户未消费 challenge 上限 + 全局总容量上限，防 **begin 轰炸打爆存储**。
   - 服务端暂存完整 `SessionData` 并绑定 `username + endpoint`（register/login 防交叉使用）。
   - finish 校验后**用后即焚**（无论成败），TTL（默认 5 分钟）过期作废 → 防重放。
3. **公钥查重 + 防克隆**（`credential.go` / `storage.go`）
   - `credential_id` 主键唯一；`public_key` 唯一索引（重复注册/重放直接拒绝）。
   - `sign_count` 单调递增校验：新 counter ≤ 存储值 → 判定克隆/回退，拒绝。
4. **凭据生命周期三态**（`active / dormant / revoked`）
   - 90 天不活跃自动休眠（`dormant_after`，默认 90 天）。
   - 休眠凭据登录需**邮箱/手机验证码重验**（`otp.go`，用后即焚 + 尝试上限）。
   - 用户可自主休眠部分凭据（不删除）；即时吊销后登录直接拒绝。
5. **签名算法白名单**（`verifier.go` / `config.go`）
   - 默认允许 ES256(-7)/EdDSA(-8)/RS256(-257)/ES384(-35)/ES512(-36)/PS256(-37)；**RS1(-65535) 强制禁止**。
   - `Verifier` 接口 + 算法注册表：新增国密 SM2 / 后量子算法 = 实现接口 + `RegisterVerifier` + 加入白名单，不改流程代码。

## 生产化 TODO

- [x] **attestation 验证**：接入 go-webauthn，attestation/clientDataJSON/rpIdHash 完整校验。
- [x] **clientDataJSON 校验**：challenge、origin ∈ RPOrigins、type、rpIdHash 均由库完成。
- [x] **OTP 发送网关**：log/smtp 两种模式，SMTP 走 STARTTLS。
- [x] **Identity 映射**：登录返回 Alias，core 自动创建 entity 并绑定（entity name = 用户名）。
- [ ] **存储后端**：`logicalStorage` 适合单实例；多实例请实现 `Storage` 接口的 Redis/数据库版本（凭据/challenge/OTP 均带 TTL 语义）。
- [ ] **克隆自动处置**：counter 回退命中时按策略自动吊销并告警。
