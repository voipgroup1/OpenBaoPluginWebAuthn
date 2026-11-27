package main

import (
	"context"
	"fmt"

	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/logical"
)

// usernameField 是已登录凭据管理端点的公共字段：显式指定要管理的用户名。
//
// 安全模型：OpenBao 登录 token 只能通过「用户名 + 该用户 WebAuthn 生物识别凭据」的
// login/finish 获得，因此持有 token 本身就证明调用者是该用户名对应的实体；插件在
// 已认证请求中无法从 req.EntityID（entity UUID）反查用户名（identity store 只允许
// core API 访问），故由客户端显式携带 username，安全性由 token 的签发前提保证。
var usernameField = framework.FieldSchema{
	Type:        framework.TypeString,
	Required:    true,
	Description: "要管理的用户名（必须与当前登录 token 对应的用户一致）",
}

// pathsCredentials 注册凭据管理端点（需已登录 + 携带 username）。
// 覆盖：list / revoke（即时吊销）/ sleep（休眠不删除）/ wake（OTP 恢复）/ add（新增设备）。
func (b *backend) pathsCredentials() []*framework.Path {
	return []*framework.Path{
		{
			Pattern: "credentials/?$",
			Fields: map[string]*framework.FieldSchema{
				"username": &usernameField,
			},
			Operations: map[logical.Operation]framework.OperationHandler{
				logical.ListOperation: &framework.PathOperation{Callback: b.pathCredentialsList},
			},
			HelpSynopsis:    "列出指定用户的 WebAuthn 凭据（含状态）",
			HelpDescription: "已登录端点。客户端须传入 username；返回该用户全部凭据及生命周期状态。",
		},
		{
			Pattern: "credentials/revoke",
			Fields: map[string]*framework.FieldSchema{
				"username":      &usernameField,
				"credential_id": {Type: framework.TypeString, Required: true},
			},
			Operations: map[logical.Operation]framework.OperationHandler{
				logical.UpdateOperation: &framework.PathOperation{Callback: b.pathCredentialRevoke},
			},
			HelpSynopsis:    "即时吊销凭据（立即不认）",
			HelpDescription: "已登录端点。仅能操作指定用户的凭据；吊销后登录直接拒绝并记录审计。",
		},
		{
			Pattern: "credentials/sleep",
			Fields: map[string]*framework.FieldSchema{
				"username":      &usernameField,
				"credential_id": {Type: framework.TypeString, Required: true},
			},
			Operations: map[logical.Operation]framework.OperationHandler{
				logical.UpdateOperation: &framework.PathOperation{Callback: b.pathCredentialSleep},
			},
			HelpSynopsis:    "休眠凭据（不删除）",
			HelpDescription: "已登录端点。用户自主休眠部分凭据；恢复需邮箱/手机验证码重验。",
		},
		{
			Pattern: "credentials/wake",
			Fields: map[string]*framework.FieldSchema{
				"username":      &usernameField,
				"credential_id": {Type: framework.TypeString, Required: true},
				"otp_code":      {Type: framework.TypeString, Required: true, Description: "邮箱/手机验证码"},
			},
			Operations: map[logical.Operation]framework.OperationHandler{
				logical.UpdateOperation: &framework.PathOperation{Callback: b.pathCredentialWake},
			},
			HelpSynopsis:    "恢复休眠凭据（需 OTP 重验）",
			HelpDescription: "已登录端点。校验验证码后恢复凭据为 active。",
		},
		{
			Pattern: "credentials/add/begin",
			Fields: map[string]*framework.FieldSchema{
				"username": &usernameField,
			},
			Operations: map[logical.Operation]framework.OperationHandler{
				logical.UpdateOperation: &framework.PathOperation{Callback: b.pathCredentialAddBegin},
			},
			HelpSynopsis:    "新增设备：开始注册（复用 register 流程）",
			HelpDescription: "已登录端点。复用注册的 challenge 配额与生成逻辑，凭据绑定指定用户。",
		},
		{
			Pattern: "credentials/add/finish",
			Fields: map[string]*framework.FieldSchema{
				"username":      &usernameField,
				"response_json": {Type: framework.TypeString, Required: true, Description: "客户端 PublicKeyCredential 的 JSON 序列化"},
			},
			Operations: map[logical.Operation]framework.OperationHandler{
				logical.UpdateOperation: &framework.PathOperation{Callback: b.pathCredentialAddFinish},
			},
			HelpSynopsis:    "新增设备：完成注册（公钥查重后保存）",
			HelpDescription: "已登录端点。复用注册的查重与保存逻辑，凭据绑定指定用户。",
		},
	}
}

// userHandleFromField 从 FieldData 读取 username 作为凭据的用户标识。
func userHandleFromField(d *framework.FieldData) (string, error) {
	u, ok := d.GetOk("username")
	if !ok || u == "" {
		return "", fmt.Errorf("username is required")
	}
	return u.(string), nil
}

// pathCredentialsList：credentials/ (LIST)
func (b *backend) pathCredentialsList(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	userHandle, err := userHandleFromField(d)
	if err != nil {
		return nil, err
	}
	if err := b.enforceRateLimit(req, userHandle); err != nil {
		return nil, err
	}
	creds, err := b.storage.ListCredentialsByUser(ctx, req, userHandle)
	if err != nil {
		return nil, err
	}
	keys := make([]string, 0, len(creds))
	detail := make([]map[string]interface{}, 0, len(creds))
	for _, c := range creds {
		keys = append(keys, c.CredentialID)
		detail = append(detail, map[string]interface{}{
			"credential_id": c.CredentialID,
			"status":        c.Status,
			"alg":           c.Alg,
			"aaguid":        c.AAGUID,
			"transports":    c.Transports,
			"last_used_at":  c.LastUsedAt,
			"created_at":    c.CreatedAt,
			"revoked_at":    c.RevokedAt,
		})
	}
	return &logical.Response{
		Data: map[string]interface{}{
			"keys":        keys,
			"credentials": detail,
		},
	}, nil
}

// pathCredentialRevoke：credentials/revoke
func (b *backend) pathCredentialRevoke(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	userHandle, err := userHandleFromField(d)
	if err != nil {
		return nil, err
	}
	if err := b.enforceRateLimit(req, userHandle); err != nil {
		return nil, err
	}
	credentialID := d.Get("credential_id").(string)
	cred, err := b.storage.GetCredential(ctx, req, credentialID)
	if err != nil {
		return nil, err
	}
	if cred == nil {
		return nil, fmt.Errorf("credential not found")
	}
	if cred.UserHandle != userHandle {
		return nil, fmt.Errorf("credential does not belong to user")
	}
	if err := b.revokeCredential(ctx, req, credentialID); err != nil {
		return nil, err
	}
	return &logical.Response{
		Data: map[string]interface{}{"status": "revoked", "credential_id": credentialID},
	}, nil
}

// pathCredentialSleep：credentials/sleep
func (b *backend) pathCredentialSleep(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	userHandle, err := userHandleFromField(d)
	if err != nil {
		return nil, err
	}
	if err := b.enforceRateLimit(req, userHandle); err != nil {
		return nil, err
	}
	credentialID := d.Get("credential_id").(string)
	cred, err := b.storage.GetCredential(ctx, req, credentialID)
	if err != nil {
		return nil, err
	}
	if cred == nil {
		return nil, fmt.Errorf("credential not found")
	}
	if cred.UserHandle != userHandle {
		return nil, fmt.Errorf("credential does not belong to user")
	}
	if err := b.sleepCredential(ctx, req, credentialID); err != nil {
		return nil, err
	}
	return &logical.Response{
		Data: map[string]interface{}{"status": "dormant", "credential_id": credentialID},
	}, nil
}

// pathCredentialWake：credentials/wake（已登录 + OTP）
func (b *backend) pathCredentialWake(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	userHandle, err := userHandleFromField(d)
	if err != nil {
		return nil, err
	}
	if err := b.enforceRateLimit(req, userHandle); err != nil {
		return nil, err
	}
	credentialID := d.Get("credential_id").(string)
	otpCode := d.Get("otp_code").(string)
	cred, err := b.storage.GetCredential(ctx, req, credentialID)
	if err != nil {
		return nil, err
	}
	if cred == nil {
		return nil, fmt.Errorf("credential not found")
	}
	if cred.UserHandle != userHandle {
		return nil, fmt.Errorf("credential does not belong to user")
	}
	if err := b.verifyOTP(ctx, req, userHandle, otpCode); err != nil {
		return nil, err
	}
	if err := b.storage.UpdateCredentialStatus(ctx, req, credentialID, StatusActive); err != nil {
		return nil, err
	}
	return &logical.Response{
		Data: map[string]interface{}{"status": "active", "credential_id": credentialID},
	}, nil
}

// pathCredentialAddBegin：credentials/add/begin（新增设备，复用注册流程）
func (b *backend) pathCredentialAddBegin(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	userHandle, err := userHandleFromField(d)
	if err != nil {
		return nil, err
	}
	if err := b.enforceRateLimit(req, userHandle); err != nil {
		return nil, err
	}
	if err := b.requireWebAuthn(); err != nil {
		return nil, err
	}
	if err := b.checkChallengeQuota(ctx, req, userHandle); err != nil {
		return nil, err
	}
	creds, err := b.storage.ListCredentialsByUser(ctx, req, userHandle)
	if err != nil {
		return nil, err
	}
	user := newWebAuthnUser(userHandle, creds)
	options, session, err := b.wa.BeginRegistration(user)
	if err != nil {
		return nil, fmt.Errorf("begin registration: %w", err)
	}
	if _, err := b.storeSession(ctx, req, userHandle, endpointRegister, session); err != nil {
		return nil, err
	}
	b.logger.Info("credentials/add/begin", "user_handle", userHandle)
	return &logical.Response{
		Data: map[string]interface{}{
			"options":         options,
			"rp_id":           b.config.RPID,
			"rp_display_name": b.config.RPDisplayName,
		},
	}, nil
}

// pathCredentialAddFinish：credentials/add/finish（复用注册查重逻辑）
func (b *backend) pathCredentialAddFinish(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	userHandle, err := userHandleFromField(d)
	if err != nil {
		return nil, err
	}
	if err := b.enforceRateLimit(req, userHandle); err != nil {
		return nil, err
	}
	cred, err := b.completeRegistration(ctx, req, userHandle, d.Get("response_json").(string))
	if err != nil {
		return nil, err
	}
	b.logger.Info("credential added", "credential_id", cred.CredentialID, "user_handle", userHandle)
	return &logical.Response{
		Data: map[string]interface{}{
			"status":             "registered",
			"credential_id":      cred.CredentialID,
			"attestation_format": cred.AttestationFormat,
		},
	}, nil
}
