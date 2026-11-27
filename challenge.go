package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/openbao/openbao/sdk/v2/logical"
)

// challenge 端点语义：begin 生成 register|login 两类；防止交叉使用。
const (
	endpointRegister = "register"
	endpointLogin    = "login"
)

// challengeRecord 是服务端暂存的挑战记录。
// 唯一性四层保障：
//  1. 32 字节 CSPRNG 随机（go-webauthn 内部使用 crypto/rand）；
//  2. 服务端暂存并绑定 username + endpoint + SessionData；
//  3. finish 时由 go-webauthn 校验 clientDataJSON.challenge 与暂存一致后“用后即焚”；
//  4. TTL（默认 5 分钟）过期作废。
//
// SessionData 携带 go-webauthn 完成注册/登录仪式所需的全部会话状态
// （challenge、rpId、origin、allowed credential 列表、过期时间等）。
type challengeRecord struct {
	Challenge   string                `json:"challenge"`
	Username    string                `json:"username"`
	Endpoint    string                `json:"endpoint"` // register | login
	CreatedAt   time.Time             `json:"created_at"`
	ExpiresAt   time.Time             `json:"expires_at"`
	Used        bool                  `json:"used"`
	SessionData *webauthn.SessionData `json:"session_data,omitempty"`
}

// generateChallenge 使用 CSPRNG 生成 32 字节随机 challenge（base64url 无填充）。
// 部署版以 go-webauthn 生成挑战为主；此处保留用于配额预检与 fallback。
func generateChallenge() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("crypto/rand read failed: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// checkChallengeQuota 执行 challenge 配额检查（begin 前置）。
// 配额维度（防 DoS 打爆 challenge 存储）：
//   - 每用户未消费 challenge 数 ≤ ChallengeMaxPerUser；
//   - 全局未消费 challenge 总数 ≤ ChallengeMaxTotal；
//   - 同用户/同 IP 的 begin 频率由限流中间件兜底。
func (b *backend) checkChallengeQuota(ctx context.Context, req *logical.Request, username string) error {
	if username == "" {
		return fmt.Errorf("username is required")
	}
	pending, err := b.storage.CountPendingChallenges(ctx, req, username)
	if err != nil {
		return err
	}
	if pending >= b.config.ChallengeMaxPerUser {
		return fmt.Errorf("challenge quota exceeded for user %q (pending=%d, limit=%d)",
			username, pending, b.config.ChallengeMaxPerUser)
	}
	total, err := b.storage.CountPendingChallengesTotal(ctx, req)
	if err != nil {
		return err
	}
	if total >= b.config.ChallengeMaxTotal {
		return fmt.Errorf("challenge storage exhausted (pending=%d, limit=%d)",
			total, b.config.ChallengeMaxTotal)
	}
	return nil
}

// storeSession 暂存 go-webauthn 产生的 SessionData（challenge 用后即焚）。
// challenge 字段即 SessionData.Challenge。
func (b *backend) storeSession(ctx context.Context, req *logical.Request, username, endpoint string, session *webauthn.SessionData) (*challengeRecord, error) {
	rec := &challengeRecord{
		Challenge:   session.Challenge,
		Username:    username,
		Endpoint:    endpoint,
		CreatedAt:   b.now(),
		ExpiresAt:   b.now().Add(b.config.ChallengeTTL),
		Used:        false,
		SessionData: session,
	}
	if err := b.storage.PutChallenge(ctx, req, rec); err != nil {
		return nil, err
	}
	return rec, nil
}

// finishChallenge 取回 challenge 并“用后即焚”：无论后续成败都立即删除，防重放。
// 返回的 record 供调用方比对 clientDataJSON.challenge 与 endpoint。
func (b *backend) finishChallenge(ctx context.Context, req *logical.Request, username, endpoint, challenge string) (*challengeRecord, error) {
	rec, err := b.storage.GetChallenge(ctx, req, username, challenge)
	if err != nil {
		return nil, err
	}
	if rec == nil {
		return nil, fmt.Errorf("challenge not found")
	}
	// 无论成败都先删除（用后即焚）
	defer b.storage.DeleteChallenge(ctx, req, username, challenge)

	if rec.Used {
		return nil, fmt.Errorf("challenge already used (replay detected)")
	}
	if rec.Endpoint != endpoint {
		return nil, fmt.Errorf("challenge endpoint mismatch: got %q want %q", rec.Endpoint, endpoint)
	}
	if b.now().After(rec.ExpiresAt) {
		return nil, fmt.Errorf("challenge expired")
	}
	return rec, nil
}
