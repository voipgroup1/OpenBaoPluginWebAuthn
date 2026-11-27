package main

import (
	"context"
	"encoding/base64"
	"fmt"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/logical"
)

// pathsAuth 注册 WebAuthn 注册与登录 4 个认证端点（未认证可访问）。
// 部署版协议流程由 go-webauthn 完成：
//   - begin：生成标准 PublicKeyCredentialCreationOptions / RequestOptionsJSON；
//   - finish：完整验证 attestation（格式/证书链/签名）、clientDataJSON
//     （type/challenge/origin/rpIdHash）、assertion 签名与 counter 防克隆。
func (b *backend) pathsAuth() []*framework.Path {
	return []*framework.Path{
		{
			Pattern: "register/begin",
			Fields: map[string]*framework.FieldSchema{
				"username": {Type: framework.TypeString, Required: true, Description: "用户名（≤64 字节，作为 userHandle 并绑定 OpenBao Identity Entity）"},
			},
			Operations: map[logical.Operation]framework.OperationHandler{
				logical.UpdateOperation: &framework.PathOperation{Callback: b.pathRegisterBegin},
			},
			HelpSynopsis:    "开始注册：限流+配额检查 → 生成标准 WebAuthn 注册选项",
			HelpDescription: "未认证端点。返回 PublicKeyCredentialCreationOptionsJSON，客户端据此调用 navigator.credentials.create()。",
		},
		{
			Pattern: "register/finish",
			Fields: map[string]*framework.FieldSchema{
				"username":      {Type: framework.TypeString, Required: true},
				"response_json": {Type: framework.TypeString, Required: true, Description: "客户端 PublicKeyCredential 的 JSON 序列化（含 attestationObject/clientDataJSON）"},
			},
			Operations: map[logical.Operation]framework.OperationHandler{
				logical.UpdateOperation: &framework.PathOperation{Callback: b.pathRegisterFinish},
			},
			HelpSynopsis:    "完成注册：attestation 验证 → challenge 用后即焚 → 公钥查重 → 保存凭据",
			HelpDescription: "未认证端点。go-webauthn 校验 attestation 与 clientDataJSON；公钥唯一索引查重 + credential_id 查重，防重复注册与重放。",
		},
		{
			Pattern: "login/begin",
			Fields: map[string]*framework.FieldSchema{
				"username": {Type: framework.TypeString, Required: true},
			},
			Operations: map[logical.Operation]framework.OperationHandler{
				logical.UpdateOperation: &framework.PathOperation{Callback: b.pathLoginBegin},
			},
			HelpSynopsis:    "开始登录：限流+配额检查 → 生成标准 WebAuthn 断言选项",
			HelpDescription: "未认证端点。返回 PublicKeyCredentialRequestOptionsJSON，客户端据此调用 navigator.credentials.get()。",
		},
		{
			Pattern: "login/finish",
			Fields: map[string]*framework.FieldSchema{
				"username":      {Type: framework.TypeString, Required: true},
				"response_json": {Type: framework.TypeString, Required: true, Description: "客户端 PublicKeyCredential 的 JSON 序列化（含 authenticatorData/clientDataJSON/signature）"},
				"otp_code":      {Type: framework.TypeString, Description: "凭据休眠时必填（邮箱/手机验证码）"},
			},
			Operations: map[logical.Operation]framework.OperationHandler{
				logical.UpdateOperation: &framework.PathOperation{Callback: b.pathLoginFinish},
			},
			HelpSynopsis:    "完成登录：断言验签 → counter 防克隆 → 状态检查 → 签发 Token",
			HelpDescription: "未认证端点。go-webauthn 验签 assertionSignedData 并更新 counter；凭据已吊销拒绝；休眠凭据需 OTP 恢复后签发。",
		},
	}
}

// requireWebAuthn 确保 RP 配置已就绪（rp_id + rp_origins）。
func (b *backend) requireWebAuthn() error {
	if b.wa == nil {
		return fmt.Errorf("webauthn not configured: set rp_id and rp_origins via config endpoint first")
	}
	return nil
}

// pathRegisterBegin：register/begin
func (b *backend) pathRegisterBegin(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	username := d.Get("username").(string)
	if err := b.enforceRateLimit(req, username); err != nil {
		return nil, err
	}
	if err := b.requireWebAuthn(); err != nil {
		return nil, err
	}
	if len([]byte(username)) > 64 {
		return nil, fmt.Errorf("username must be at most 64 bytes (WebAuthn user handle limit)")
	}
	if err := b.checkChallengeQuota(ctx, req, username); err != nil {
		return nil, err
	}

	// 已有凭据作为排除列表（防止同一设备/同一公钥重复注册）。
	creds, err := b.storage.ListCredentialsByUser(ctx, req, username)
	if err != nil {
		return nil, err
	}
	user := newWebAuthnUser(username, creds)

	options, session, err := b.wa.BeginRegistration(user)
	if err != nil {
		return nil, fmt.Errorf("begin registration: %w", err)
	}
	if _, err := b.storeSession(ctx, req, username, endpointRegister, session); err != nil {
		return nil, err
	}
	b.logger.Info("register/begin", "username", username)
	return &logical.Response{
		Data: map[string]interface{}{
			"options":         options,
			"rp_id":           b.config.RPID,
			"rp_display_name": b.config.RPDisplayName,
		},
	}, nil
}

// pathRegisterFinish：register/finish
func (b *backend) pathRegisterFinish(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	username := d.Get("username").(string)
	if err := b.enforceRateLimit(req, username); err != nil {
		return nil, err
	}
	cred, err := b.completeRegistration(ctx, req, username, d.Get("response_json").(string))
	if err != nil {
		return nil, err
	}
	return &logical.Response{
		Data: map[string]interface{}{
			"status":             "registered",
			"credential_id":      cred.CredentialID,
			"attestation_format": cred.AttestationFormat,
		},
	}, nil
}

// completeRegistration 完成一次 WebAuthn 注册（register/finish 与 credentials/add/finish 共用）：
//  1. 解析客户端响应 → 2. challenge 用后即焚 → 3. COSE 算法白名单
//  4. go-webauthn 校验 attestation + clientDataJSON + rpIdHash → 5. 公钥/凭据查重 → 6. 保存
func (b *backend) completeRegistration(ctx context.Context, req *logical.Request, username, responseJSON string) (*Credential, error) {
	if err := b.requireWebAuthn(); err != nil {
		return nil, err
	}

	// 1) 解析客户端 WebAuthn 响应（含 clientDataJSON / attestationObject）
	parsed, err := protocol.ParseCredentialCreationResponseBytes([]byte(responseJSON))
	if err != nil {
		return nil, fmt.Errorf("invalid webauthn response: %w", err)
	}
	challenge := string(parsed.Response.CollectedClientData.Challenge)

	// 2) challenge 用后即焚 + endpoint 防交叉
	rec, err := b.finishChallenge(ctx, req, username, endpointRegister, challenge)
	if err != nil {
		return nil, err
	}
	if rec.SessionData == nil {
		return nil, fmt.Errorf("challenge session data missing")
	}

	// 3) COSE 算法白名单（从 attestation 的公钥 COSE 头解析，不信任客户端单独字段）
	var pkData webauthncose.PublicKeyData
	if err := webauthncbor.Unmarshal(parsed.Response.AttestationObject.AuthData.AttData.CredentialPublicKey, &pkData); err != nil {
		return nil, fmt.Errorf("invalid COSE public key: %w", err)
	}
	alg := pkData.Algorithm
	if !b.config.allowedAlg(alg) {
		return nil, fmt.Errorf("algorithm %d is not in allowed_algorithms", alg)
	}

	// 4) go-webauthn 完整创建凭据：
	//    - 校验 clientDataJSON（type=webauthn.create、challenge 一致、origin ∈ RPOrigins）；
	//    - 校验 rpIdHash 与 RPID 一致；
	//    - 验证 attestation statement（none/packed/tpm/apple/android-key/fido-u2f 等）；
	//    - 生成凭据（ID/公钥 COSE/attestation 类型/AAGUID/counter）。
	user := newWebAuthnUser(username, nil)
	wc, err := b.wa.CreateCredential(user, *rec.SessionData, parsed)
	if err != nil {
		return nil, fmt.Errorf("credential verification failed: %w", err)
	}

	// 5) 公钥唯一索引查重（防重复注册/重放）+ credential_id 查重
	credentialID := base64.RawURLEncoding.EncodeToString(wc.ID)
	exists, err := b.storage.CredentialExistsByPublicKey(ctx, req, wc.PublicKey)
	if err != nil {
		return nil, err
	}
	if exists {
		return nil, fmt.Errorf("public key already registered (duplicate/replay rejected)")
	}
	existing, err := b.storage.GetCredential(ctx, req, credentialID)
	if err != nil {
		return nil, err
	}
	if existing != nil {
		return nil, fmt.Errorf("credential_id already registered")
	}

	// 6) 保存凭据
	cred := &Credential{
		CredentialID:      credentialID,
		PublicKey:         wc.PublicKey, // COSE 编码（与 go-webauthn 验签格式一致）
		UserHandle:        username,
		SignCount:         wc.Authenticator.SignCount,
		Status:            StatusActive,
		Alg:               alg,
		AAGUID:            aaguidToHex(wc.Authenticator.AAGUID),
		Transports:        transportProtocolToStrings(wc.Transport),
		Attestation:       wc.AttestationType,   // none/basic_full/...
		AttestationFormat: wc.AttestationFormat, // packed/tpm/apple/...
		CreatedAt:         b.now(),
	}
	if err := b.storage.SaveCredential(ctx, req, cred); err != nil {
		return nil, err
	}
	b.logger.Info("credential registered", "credential_id", credentialID, "user_handle", username,
		"alg", alg, "attestation_format", wc.AttestationFormat)
	return cred, nil
}

// pathLoginBegin：login/begin
func (b *backend) pathLoginBegin(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	username := d.Get("username").(string)
	if err := b.enforceRateLimit(req, username); err != nil {
		return nil, err
	}
	if err := b.requireWebAuthn(); err != nil {
		return nil, err
	}
	if err := b.checkChallengeQuota(ctx, req, username); err != nil {
		return nil, err
	}

	creds, err := b.storage.ListCredentialsByUser(ctx, req, username)
	if err != nil {
		return nil, err
	}
	if len(creds) == 0 {
		return nil, fmt.Errorf("no credentials registered for user")
	}
	user := newWebAuthnUser(username, creds)

	options, session, err := b.wa.BeginLogin(user)
	if err != nil {
		return nil, fmt.Errorf("begin login: %w", err)
	}
	if _, err := b.storeSession(ctx, req, username, endpointLogin, session); err != nil {
		return nil, err
	}

	// 提示前端：是否存在休眠凭据（需 OTP 恢复）。
	dormantExists := false
	for _, c := range creds {
		if b.enforceDormancy(c) == StatusDormant {
			dormantExists = true
			break
		}
	}
	b.logger.Info("login/begin", "username", username, "dormant_exists", dormantExists)
	return &logical.Response{
		Data: map[string]interface{}{
			"options":        options,
			"rp_id":          b.config.RPID,
			"dormant_exists": dormantExists,
		},
	}, nil
}

// pathLoginFinish：login/finish
func (b *backend) pathLoginFinish(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	username := d.Get("username").(string)
	if err := b.enforceRateLimit(req, username); err != nil {
		return nil, err
	}
	if err := b.requireWebAuthn(); err != nil {
		return nil, err
	}

	// 1) 解析断言响应（authenticatorData / clientDataJSON / signature）
	parsed, err := protocol.ParseCredentialRequestResponseBytes([]byte(d.Get("response_json").(string)))
	if err != nil {
		return nil, fmt.Errorf("invalid webauthn response: %w", err)
	}
	challenge := string(parsed.Response.CollectedClientData.Challenge)

	// 2) challenge 用后即焚 + endpoint 防交叉
	rec, err := b.finishChallenge(ctx, req, username, endpointLogin, challenge)
	if err != nil {
		return nil, err
	}
	if rec.SessionData == nil {
		return nil, fmt.Errorf("challenge session data missing")
	}

	// 3) 取该用户全部未吊销凭据（含 dormant）作为候选
	creds, err := b.storage.ListCredentialsByUser(ctx, req, username)
	if err != nil {
		return nil, err
	}
	if len(creds) == 0 {
		return nil, fmt.Errorf("no credentials registered for user")
	}
	user := newWebAuthnUser(username, creds)

	// 4) go-webauthn 完整校验断言：
	//    - clientDataJSON（type=webauthn.get、challenge 一致、origin ∈ RPOrigins）；
	//    - rpIdHash 与 RPID 一致；
	//    - 用存储公钥验证 assertion 签名（authenticatorData || SHA-256(clientDataJSON)）；
	//    - counter 单调性检查（CloneWarning 标志）。
	wc, err := b.wa.ValidateLogin(user, *rec.SessionData, parsed)
	if err != nil {
		return nil, fmt.Errorf("assertion verification failed: %w", err)
	}
	if wc.Authenticator.CloneWarning {
		b.logger.Error("possible cloned credential detected", "credential_id", base64.RawURLEncoding.EncodeToString(wc.ID))
		return nil, fmt.Errorf("credential clone detected: sign counter regression")
	}
	credentialID := base64.RawURLEncoding.EncodeToString(wc.ID)

	// 5) 凭据归属 + 状态检查（含 90 天休眠策略）
	cred, err := b.storage.GetCredential(ctx, req, credentialID)
	if err != nil {
		return nil, err
	}
	if cred == nil {
		return nil, fmt.Errorf("credential not found")
	}
	if cred.UserHandle != username {
		return nil, fmt.Errorf("credential does not belong to user")
	}
	status := b.enforceDormancy(cred)
	if status == StatusRevoked {
		return nil, fmt.Errorf("credential revoked")
	}

	// 6) 休眠凭据 → OTP 恢复（邮箱/手机验证码）
	if status == StatusDormant {
		if err := b.recoverDormantCredential(ctx, req, username, credentialID, d.Get("otp_code").(string)); err != nil {
			return nil, err
		}
		b.logger.Info("dormant credential recovered", "credential_id", credentialID)
	}

	// 7) 更新 last_used_at + counter（go-webauthn 更新后的 sign count）
	if err := b.storage.TouchCredential(ctx, req, credentialID, wc.Authenticator.SignCount); err != nil {
		return nil, err
	}

	// 8) 签发 OpenBao Token（Alias 绑定 OpenBao Identity Entity，由 core 自动创建/关联）
	b.logger.Info("login success", "username", username, "credential_id", credentialID)
	return b.successAuth(cred), nil
}

// successAuth 构造成功登录的 Auth 响应。
func (b *backend) successAuth(cred *Credential) *logical.Response {
	// 默认策略 + config.token_policies 配置的附加策略（用于授权管理自己的凭据等）。
	policies := append([]string{"default"}, b.config.TokenPolicies...)
	return &logical.Response{
		Auth: &logical.Auth{
			InternalData: map[string]interface{}{},
			Policies:     policies,
			Period:       24 * time.Hour,
			// 不能把用户名直接当作 EntityID：OpenBao 要求 EntityID 是 identity 系统中真实存在的
			// entity UUID。这里像 userpass 一样只提供 Alias，core 会自动创建/复用 entity 并绑定 alias，
			// 从而保证 token 的 ACL = token policies + entity policies 正常生效。
			Alias: &logical.Alias{
				Name:      cred.UserHandle,
				MountType: "webauthn",
			},
			Metadata: map[string]string{
				"credential_id": cred.CredentialID,
				"user_handle":   cred.UserHandle,
			},
		},
	}
}

// keepWeChatnRef 避免未使用 import（webauthn 类型引用占位）。
var _ = webauthn.Credential{}
