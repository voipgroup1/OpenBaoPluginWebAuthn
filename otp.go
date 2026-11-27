package main

import (
	"context"
	"crypto/rand"
	"fmt"
	"net/smtp"
	"strings"
	"time"

	"github.com/openbao/openbao/sdk/v2/logical"
)

// otpRecord 是“休眠凭据恢复”的一次性验证码记录。
// 防轰炸：每用户每小时发送上限（OTPMaxPerHour）+ 尝试次数上限 + 用后即焚。
type otpRecord struct {
	Code      string    `json:"code"`
	Username  string    `json:"username"`
	To        string    `json:"to,omitempty"` // 发送目标（邮箱）
	Purpose   string    `json:"purpose"`      // wake: 休眠恢复
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
	Attempts  int       `json:"attempts"`
	Used      bool      `json:"used"`
}

// generateOTP 生成 6 位数字验证码（CSPRNG）。
func generateOTP() (string, error) {
	buf := make([]byte, 4)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("crypto/rand read failed: %w", err)
	}
	n := (int(buf[0])<<24 | int(buf[1])<<16 | int(buf[2])<<8 | int(buf[3])) % 1000000
	return fmt.Sprintf("%06d", n), nil
}

// requestOTP 生成并“发送”验证码（防轰炸配额检查）。
// 发送通道由配置 otp_send_mode 决定：
//   - log  ：仅记录日志，不真实发送（测试/联调模式）；
//   - smtp：通过 SMTP 发送邮件到 rec.To（生产模式）。
func (b *backend) requestOTP(ctx context.Context, req *logical.Request, username, purpose, to string) (*otpRecord, error) {
	if username == "" {
		return nil, fmt.Errorf("username is required")
	}
	sent, err := b.storage.CountOTPSent(ctx, req, username, b.now().Add(-time.Hour))
	if err != nil {
		return nil, err
	}
	if sent >= b.config.OTPMaxPerHour {
		return nil, fmt.Errorf("OTP rate limit exceeded for user %q (sent=%d, max=%d)",
			username, sent, b.config.OTPMaxPerHour)
	}
	code, err := generateOTP()
	if err != nil {
		return nil, err
	}
	rec := &otpRecord{
		Code:      code,
		Username:  username,
		To:        to,
		Purpose:   purpose,
		CreatedAt: b.now(),
		ExpiresAt: b.now().Add(b.config.OTPTTL),
		Attempts:  0,
		Used:      false,
	}
	if err := b.storage.PutOTP(ctx, req, rec); err != nil {
		return nil, err
	}
	if err := b.sendOTP(rec); err != nil {
		// 发送失败 → 立即作废该验证码，避免出现无法送达的悬空记录
		_ = b.storage.DeleteOTP(ctx, req, username)
		return nil, err
	}
	return rec, nil
}

// sendOTP 依据 otp_send_mode 发送验证码邮件。
// smtp 模式使用 net/smtp（支持 STARTTLS）；发送目标为 rec.To（otp/send 传入的 email）。
func (b *backend) sendOTP(rec *otpRecord) error {
	switch b.config.OTPSendMode {
	case "smtp":
		if rec.To == "" {
			return fmt.Errorf("otp_send_mode=smtp requires an email address")
		}
		if b.config.SMTPHost == "" || b.config.SMTPFrom == "" {
			return fmt.Errorf("smtp not configured: smtp_host and smtp_from are required")
		}
		if err := b.sendSMTPMail(rec.To, rec.Code); err != nil {
			return fmt.Errorf("smtp send failed: %w", err)
		}
		b.logger.Info("OTP emailed", "username", rec.Username, "to", rec.To, "purpose", rec.Purpose,
			"ttl_seconds", int(b.config.OTPTTL.Seconds()))
	case "log", "":
		// 测试模式：验证码仅记录日志，不下发。
		b.logger.Info("OTP issued (log mode; not delivered)", "username", rec.Username,
			"purpose", rec.Purpose, "code", rec.Code, "ttl_seconds", int(b.config.OTPTTL.Seconds()))
	default:
		return fmt.Errorf("unknown otp_send_mode %q (supported: log, smtp)", b.config.OTPSendMode)
	}
	return nil
}

// sendSMTPMail 通过 SMTP（STARTTLS）发送验证码邮件。
func (b *backend) sendSMTPMail(to, code string) error {
	addr := fmt.Sprintf("%s:%d", b.config.SMTPHost, b.config.SMTPPort)
	from := b.config.SMTPFrom
	subject := "OpenBao WebAuthn 恢复验证码"
	body := fmt.Sprintf("您的 OpenBao 凭据恢复验证码：%s\n有效期：%d 分钟\n如非本人操作，请忽略本邮件。\n",
		code, int(b.config.OTPTTL.Minutes()))
	msg := fmt.Sprintf("From: %s\r\nTo: %s\r\nSubject: %s\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n%s",
		from, to, subject, body)

	var auth smtp.Auth
	if b.config.SMTPUser != "" {
		auth = smtp.PlainAuth("", b.config.SMTPUser, b.config.SMTPPassword, b.config.SMTPHost)
	}
	return smtp.SendMail(addr, auth, from, []string{to}, []byte(msg))
}

// redactEmail 日志脱敏（保留首尾字符）。
func redactEmail(s string) string {
	if s == "" {
		return ""
	}
	if len(s) <= 6 {
		return "***"
	}
	at := strings.LastIndex(s, "@")
	if at <= 0 {
		return s[:2] + "***"
	}
	return s[:2] + "***" + s[at:]
}

// verifyOTP 校验验证码：用后即焚；失败计数达到上限即作废。
func (b *backend) verifyOTP(ctx context.Context, req *logical.Request, username, code string) error {
	rec, err := b.storage.GetOTP(ctx, req, username)
	if err != nil {
		return err
	}
	if rec == nil {
		return fmt.Errorf("OTP not found")
	}
	// 无论成败最终删除（用后即焚，防暴力/重放）
	defer b.storage.DeleteOTP(ctx, req, username)

	if rec.Used {
		return fmt.Errorf("OTP already used")
	}
	if b.now().After(rec.ExpiresAt) {
		return fmt.Errorf("OTP expired")
	}
	if rec.Attempts >= b.config.OTPMaxAttempts {
		return fmt.Errorf("too many OTP attempts")
	}
	if rec.Code != code {
		rec.Attempts++
		if err := b.storage.PutOTP(ctx, req, rec); err != nil {
			return err
		}
		return fmt.Errorf("invalid OTP (attempt %d/%d)", rec.Attempts, b.config.OTPMaxAttempts)
	}
	return nil
}

// recoverDormantCredential 是休眠恢复的完整动作：校验 OTP → 恢复凭据 active。
// 由 login/finish（主流程）与 otp/verify（独立校验）共用。
func (b *backend) recoverDormantCredential(ctx context.Context, req *logical.Request, username, credentialID, otpCode string) error {
	if otpCode == "" {
		return fmt.Errorf("credential is dormant: otp_code is required for recovery")
	}
	if err := b.verifyOTP(ctx, req, username, otpCode); err != nil {
		return err
	}
	cred, err := b.storage.GetCredential(ctx, req, credentialID)
	if err != nil {
		return err
	}
	if cred == nil {
		return fmt.Errorf("credential not found")
	}
	if cred.Status == StatusRevoked {
		return fmt.Errorf("revoked credentials cannot be recovered")
	}
	// 恢复后凭据必须属于该用户，防止跨用户唤醒
	if cred.UserHandle != username {
		return fmt.Errorf("credential does not belong to user")
	}
	return b.storage.UpdateCredentialStatus(ctx, req, credentialID, StatusActive)
}
