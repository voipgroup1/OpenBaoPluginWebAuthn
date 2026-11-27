package main

import (
	"context"
	"encoding/base64"
	"fmt"
	"time"

	"github.com/openbao/openbao/sdk/v2/logical"
)

// CredentialStatus 凭据生命周期三态：
//   - active ：可正常登录；
//   - dormant：90 天未登录自动休眠 / 用户自主休眠（不删除），恢复需 OTP 重验；
//   - revoked：即时吊销，立即不认（登录直接拒绝）。
type CredentialStatus string

const (
	StatusActive  CredentialStatus = "active"
	StatusDormant CredentialStatus = "dormant"
	StatusRevoked CredentialStatus = "revoked"
)

// Credential 是存储的 WebAuthn 公钥凭据。
// 唯一性/防克隆设计：
//   - CredentialID 主键唯一（base64url 编码的原始 credential rawId）；
//   - PublicKey 唯一索引（注册时查重，防同一公钥重复注册/重放）；以 COSE 编码存储，
//     与 go-webauthn 验签格式一致；
//   - SignCount 单调递增（counter 回退 → 判定克隆）；
//   - UserHandle 对应 OpenBao Identity Entity ID（同用户可持多凭据）。
type Credential struct {
	CredentialID      string           `json:"credential_id"`
	PublicKey         []byte           `json:"public_key"`  // COSE 编码的凭据公钥
	UserHandle        string           `json:"user_handle"` // → OpenBao Entity ID
	SignCount         uint32           `json:"sign_count"`
	Status            CredentialStatus `json:"status"`
	Alg               int64            `json:"alg"`                          // COSE 算法 ID（-7 ES256 / -8 EdDSA / -257 RS256 ...）
	AAGUID            string           `json:"aaguid,omitempty"`             // 十六进制
	Transports        []string         `json:"transports,omitempty"`         // usb/nfc/ble/internal/hybrid
	Attestation       string           `json:"attestation,omitempty"`        // attestation type：none/basic_full/...
	AttestationFormat string           `json:"attestation_format,omitempty"` // packed/tpm/apple/android-key/fido-u2f/...
	// 生命周期时间戳
	LastUsedAt   *time.Time `json:"last_used_at,omitempty"`
	ExpiresAt    *time.Time `json:"expires_at,omitempty"` // 可选硬过期，默认 null（软策略）
	RevokedAt    *time.Time `json:"revoked_at,omitempty"`
	DormantSince *time.Time `json:"dormant_since,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
}

// PublicKeyB64 便于日志与响应展示。
func (c *Credential) PublicKeyB64() string {
	return base64.RawURLEncoding.EncodeToString(c.PublicKey)
}

// enforceDormancy 依据“90 天不活跃 → 休眠”策略计算凭据当前应处状态。
// 仅在 active 且 last_used_at 距今超过 DormantAfter 时返回 dormant。
func (b *backend) enforceDormancy(cred *Credential) CredentialStatus {
	if cred.Status != StatusActive {
		return cred.Status
	}
	if b.config.DormantAfter > 0 && cred.LastUsedAt != nil {
		if b.now().After(cred.LastUsedAt.Add(b.config.DormantAfter)) {
			return StatusDormant
		}
	}
	return StatusActive
}

// checkSignCount 防克隆：WebAuthn 规范要求签名 counter 单调递增。
//   - 新 counter > 0 且 ≤ 存储值 → 判定克隆/回退，拒绝并告警；
//   - 新 counter == 0 → 平台不支持 counter（允许，仅更新 last_used_at）。
func (b *backend) checkSignCount(cred *Credential, newCount uint32) error {
	if newCount > 0 && newCount <= cred.SignCount {
		return fmt.Errorf("sign count regression detected: stored=%d got=%d (possible cloned credential)",
			cred.SignCount, newCount)
	}
	return nil
}

// ---- 凭据生命周期操作（credentials 管理端点使用） ----

// revokeCredential 即时吊销：立即不认 + 记录吊销时间（审计）。
func (b *backend) revokeCredential(ctx context.Context, req *logical.Request, credentialID string) error {
	cred, err := b.storage.GetCredential(ctx, req, credentialID)
	if err != nil {
		return err
	}
	if cred == nil {
		return fmt.Errorf("credential not found")
	}
	if err := b.storage.UpdateCredentialStatus(ctx, req, credentialID, StatusRevoked); err != nil {
		return err
	}
	b.logger.Warn("credential revoked", "credential_id", credentialID, "user_handle", cred.UserHandle)
	return nil
}

// sleepCredential 用户自主休眠：置 dormant，不删除，保留凭据数据。
func (b *backend) sleepCredential(ctx context.Context, req *logical.Request, credentialID string) error {
	cred, err := b.storage.GetCredential(ctx, req, credentialID)
	if err != nil {
		return err
	}
	if cred == nil {
		return fmt.Errorf("credential not found")
	}
	if cred.Status == StatusRevoked {
		return fmt.Errorf("revoked credentials cannot be slept")
	}
	return b.storage.UpdateCredentialStatus(ctx, req, credentialID, StatusDormant)
}

// wakeCredential 恢复：仅当 OTP 校验通过后调用（见 otp.go）。
func (b *backend) wakeCredential(ctx context.Context, req *logical.Request, credentialID string) error {
	cred, err := b.storage.GetCredential(ctx, req, credentialID)
	if err != nil {
		return err
	}
	if cred == nil {
		return fmt.Errorf("credential not found")
	}
	if cred.Status == StatusRevoked {
		return fmt.Errorf("revoked credentials cannot be woken")
	}
	return b.storage.UpdateCredentialStatus(ctx, req, credentialID, StatusActive)
}
