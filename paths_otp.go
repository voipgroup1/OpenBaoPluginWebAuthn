package main

import (
	"context"
	"fmt"

	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/logical"
)

// pathsOTP 注册休眠恢复用的验证码端点（未认证可访问）。
// 主流程 login/finish 内部也会自动触发恢复；这两个端点供前端分步完成或独立校验。
func (b *backend) pathsOTP() []*framework.Path {
	return []*framework.Path{
		{
			Pattern: "otp/send",
			Fields: map[string]*framework.FieldSchema{
				"username": {Type: framework.TypeString, Required: true},
				"email":    {Type: framework.TypeString, Description: "验证码接收邮箱（otp_send_mode=smtp 时必填）"},
				"purpose":  {Type: framework.TypeString, Description: "默认 wake（休眠恢复）"},
			},
			Operations: map[logical.Operation]framework.OperationHandler{
				logical.UpdateOperation: &framework.PathOperation{Callback: b.pathOTPSend},
			},
			HelpSynopsis:    "发送一次性验证码（防轰炸限流）",
			HelpDescription: "未认证端点。每用户每小时发送上限由配置 OTPMaxPerHour 控制；smtp 模式下通过邮件发送。",
		},
		{
			Pattern: "otp/verify",
			Fields: map[string]*framework.FieldSchema{
				"username":      {Type: framework.TypeString, Required: true},
				"otp_code":      {Type: framework.TypeString, Required: true},
				"credential_id": {Type: framework.TypeString, Required: true},
			},
			Operations: map[logical.Operation]framework.OperationHandler{
				logical.UpdateOperation: &framework.PathOperation{Callback: b.pathOTPVerify},
			},
			HelpSynopsis:    "校验验证码并恢复休眠凭据",
			HelpDescription: "未认证端点。验证码用后即焚；尝试次数超限作废。",
		},
	}
}

// pathOTPSend：otp/send
func (b *backend) pathOTPSend(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	username := d.Get("username").(string)
	if err := b.enforceRateLimit(req, username); err != nil {
		return nil, err
	}
	purpose := d.Get("purpose").(string)
	if purpose == "" {
		purpose = "wake"
	}
	email := d.Get("email").(string)
	rec, err := b.requestOTP(ctx, req, username, purpose, email)
	if err != nil {
		return nil, err
	}
	data := map[string]interface{}{
		"status":      "sent",
		"username":    rec.Username,
		"purpose":     rec.Purpose,
		"ttl_seconds": int(b.config.OTPTTL.Seconds()),
	}
	// log 模式（测试）返回验证码便于联调；smtp 模式绝不回显。
	if b.config.OTPSendMode == "log" || b.config.OTPSendMode == "" {
		data["debug_code"] = rec.Code
	}
	return &logical.Response{Data: data}, nil
}

// pathOTPVerify：otp/verify
func (b *backend) pathOTPVerify(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	username := d.Get("username").(string)
	if err := b.enforceRateLimit(req, username); err != nil {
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
	if cred.UserHandle != username {
		return nil, fmt.Errorf("credential does not belong to user")
	}
	if err := b.verifyOTP(ctx, req, username, otpCode); err != nil {
		return nil, err
	}
	if err := b.storage.UpdateCredentialStatus(ctx, req, credentialID, StatusActive); err != nil {
		return nil, err
	}
	b.logger.Info("credential recovered via OTP", "credential_id", credentialID)
	return &logical.Response{
		Data: map[string]interface{}{
			"status":        "recovered",
			"credential_id": credentialID,
		},
	}, nil
}
