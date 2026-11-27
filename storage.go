package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/openbao/openbao/sdk/v2/logical"
)

// Storage 抽象插件全部持久化。
// 骨架实现基于 OpenBao logical.Storage（req.Storage）；多实例部署时应替换为
// Redis / 数据库实现（实现同一接口即可，凭据/challenge/OTP 均带 TTL 语义）。
type Storage interface {
	// ---- challenge ----
	PutChallenge(ctx context.Context, req *logical.Request, rec *challengeRecord) error
	GetChallenge(ctx context.Context, req *logical.Request, username, challenge string) (*challengeRecord, error)
	DeleteChallenge(ctx context.Context, req *logical.Request, username, challenge string) error
	CountPendingChallenges(ctx context.Context, req *logical.Request, username string) (int, error)
	CountPendingChallengesTotal(ctx context.Context, req *logical.Request) (int, error)

	// ---- credentials ----
	CredentialExistsByPublicKey(ctx context.Context, req *logical.Request, pubKey []byte) (bool, error)
	GetCredential(ctx context.Context, req *logical.Request, credentialID string) (*Credential, error)
	ListCredentialsByUser(ctx context.Context, req *logical.Request, userHandle string) ([]*Credential, error)
	SaveCredential(ctx context.Context, req *logical.Request, cred *Credential) error
	UpdateCredentialStatus(ctx context.Context, req *logical.Request, credentialID string, status CredentialStatus) error
	TouchCredential(ctx context.Context, req *logical.Request, credentialID string, signCount uint32) error

	// ---- otp ----
	PutOTP(ctx context.Context, req *logical.Request, rec *otpRecord) error
	GetOTP(ctx context.Context, req *logical.Request, username string) (*otpRecord, error)
	DeleteOTP(ctx context.Context, req *logical.Request, username string) error
	CountOTPSent(ctx context.Context, req *logical.Request, username string, since time.Time) (int, error)
}

// logicalStorage 是基于 OpenBao logical.Storage 的骨架实现。
// Key 布局：
//
//	challenge/{username}/{b64(challenge)}
//	credential/{credentialID}                    主记录
//	credential/pubkey/{b64(publicKey)}           公钥唯一索引（查重/防克隆）
//	credential/user/{userHandle}/{credentialID}  用户索引（多凭据）
//	otp/{username}
type logicalStorage struct{}

func newLogicalStorage() Storage { return &logicalStorage{} }

func pathOf(parts ...string) string { return strings.Join(parts, "/") }

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// ---------------- challenge ----------------

func (s *logicalStorage) PutChallenge(ctx context.Context, req *logical.Request, rec *challengeRecord) error {
	data, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	return req.Storage.Put(ctx, &logical.StorageEntry{
		Key:   pathOf("challenge", rec.Username, b64([]byte(rec.Challenge))),
		Value: data,
	})
}

func (s *logicalStorage) GetChallenge(ctx context.Context, req *logical.Request, username, challenge string) (*challengeRecord, error) {
	e, err := req.Storage.Get(ctx, pathOf("challenge", username, b64([]byte(challenge))))
	if err != nil {
		return nil, err
	}
	if e == nil {
		return nil, fmt.Errorf("challenge not found")
	}
	var rec challengeRecord
	if err := json.Unmarshal(e.Value, &rec); err != nil {
		return nil, err
	}
	return &rec, nil
}

func (s *logicalStorage) DeleteChallenge(ctx context.Context, req *logical.Request, username, challenge string) error {
	return req.Storage.Delete(ctx, pathOf("challenge", username, b64([]byte(challenge))))
}

// CountPendingChallenges 统计某用户未消费 challenge 数量。
// 过期记录在 begin 时懒清理（见 checkChallengeQuota）。
func (s *logicalStorage) CountPendingChallenges(ctx context.Context, req *logical.Request, username string) (int, error) {
	keys, err := req.Storage.List(ctx, pathOf("challenge", username)+"/")
	if err != nil {
		return 0, err
	}
	return len(keys), nil
}

// CountPendingChallengesTotal 统计全局未消费 challenge 总数（防存储耗尽 DoS）。
func (s *logicalStorage) CountPendingChallengesTotal(ctx context.Context, req *logical.Request) (int, error) {
	users, err := req.Storage.List(ctx, "challenge/")
	if err != nil {
		return 0, err
	}
	total := 0
	for _, u := range users {
		if !strings.HasSuffix(u, "/") {
			continue
		}
		keys, err := req.Storage.List(ctx, pathOf("challenge", u))
		if err != nil {
			return 0, err
		}
		total += len(keys)
	}
	return total, nil
}

// ---------------- credentials ----------------

func (s *logicalStorage) CredentialExistsByPublicKey(ctx context.Context, req *logical.Request, pubKey []byte) (bool, error) {
	e, err := req.Storage.Get(ctx, pathOf("credential", "pubkey", b64(pubKey)))
	if err != nil {
		return false, err
	}
	return e != nil, nil
}

func (s *logicalStorage) GetCredential(ctx context.Context, req *logical.Request, credentialID string) (*Credential, error) {
	e, err := req.Storage.Get(ctx, pathOf("credential", credentialID))
	if err != nil {
		return nil, err
	}
	if e == nil {
		return nil, nil
	}
	var cred Credential
	if err := json.Unmarshal(e.Value, &cred); err != nil {
		return nil, err
	}
	return &cred, nil
}

func (s *logicalStorage) ListCredentialsByUser(ctx context.Context, req *logical.Request, userHandle string) ([]*Credential, error) {
	keys, err := req.Storage.List(ctx, pathOf("credential", "user", userHandle)+"/")
	if err != nil {
		return nil, err
	}
	var out []*Credential
	for _, k := range keys {
		id := strings.TrimSuffix(k, "/")
		cred, err := s.GetCredential(ctx, req, id)
		if err != nil {
			return nil, err
		}
		if cred != nil {
			out = append(out, cred)
		}
	}
	return out, nil
}

func (s *logicalStorage) SaveCredential(ctx context.Context, req *logical.Request, cred *Credential) error {
	data, err := json.Marshal(cred)
	if err != nil {
		return err
	}
	// 主记录
	if err := req.Storage.Put(ctx, &logical.StorageEntry{
		Key:   pathOf("credential", cred.CredentialID),
		Value: data,
	}); err != nil {
		return err
	}
	// 公钥唯一索引（注册查重）
	if err := req.Storage.Put(ctx, &logical.StorageEntry{
		Key:   pathOf("credential", "pubkey", b64(cred.PublicKey)),
		Value: []byte(cred.CredentialID),
	}); err != nil {
		return err
	}
	// 用户索引（同一用户多凭据）
	return req.Storage.Put(ctx, &logical.StorageEntry{
		Key:   pathOf("credential", "user", cred.UserHandle, cred.CredentialID),
		Value: []byte(cred.CredentialID),
	})
}

func (s *logicalStorage) UpdateCredentialStatus(ctx context.Context, req *logical.Request, credentialID string, status CredentialStatus) error {
	cred, err := s.GetCredential(ctx, req, credentialID)
	if err != nil {
		return err
	}
	if cred == nil {
		return fmt.Errorf("credential not found")
	}
	now := time.Now()
	cred.Status = status
	switch status {
	case StatusRevoked:
		cred.RevokedAt = &now
	case StatusDormant:
		cred.DormantSince = &now
	case StatusActive:
		cred.DormantSince = nil
	}
	return s.SaveCredential(ctx, req, cred)
}

func (s *logicalStorage) TouchCredential(ctx context.Context, req *logical.Request, credentialID string, signCount uint32) error {
	cred, err := s.GetCredential(ctx, req, credentialID)
	if err != nil {
		return err
	}
	if cred == nil {
		return fmt.Errorf("credential not found")
	}
	now := time.Now()
	cred.LastUsedAt = &now
	cred.SignCount = signCount
	return s.SaveCredential(ctx, req, cred)
}

// ---------------- otp ----------------

func (s *logicalStorage) PutOTP(ctx context.Context, req *logical.Request, rec *otpRecord) error {
	data, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	return req.Storage.Put(ctx, &logical.StorageEntry{
		Key:   pathOf("otp", rec.Username),
		Value: data,
	})
}

func (s *logicalStorage) GetOTP(ctx context.Context, req *logical.Request, username string) (*otpRecord, error) {
	e, err := req.Storage.Get(ctx, pathOf("otp", username))
	if err != nil {
		return nil, err
	}
	if e == nil {
		return nil, nil
	}
	var rec otpRecord
	if err := json.Unmarshal(e.Value, &rec); err != nil {
		return nil, err
	}
	return &rec, nil
}

func (s *logicalStorage) DeleteOTP(ctx context.Context, req *logical.Request, username string) error {
	return req.Storage.Delete(ctx, pathOf("otp", username))
}

// CountOTPSent 统计 since 之后该用户收到的验证码数量（防轰炸窗口）。
func (s *logicalStorage) CountOTPSent(ctx context.Context, req *logical.Request, username string, since time.Time) (int, error) {
	keys, err := req.Storage.List(ctx, "otp/")
	if err != nil {
		return 0, err
	}
	count := 0
	for _, k := range keys {
		name := strings.TrimSuffix(k, "/")
		if name != username {
			continue
		}
		rec, err := s.GetOTP(ctx, req, name)
		if err != nil {
			return 0, err
		}
		if rec != nil && rec.CreatedAt.After(since) {
			count++
		}
	}
	return count, nil
}
