package redis

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/google/uuid"

	"cyberpulse/backend/internal/crypto"
	"cyberpulse/backend/internal/models"
)

type RefreshSession struct {
	UserID    string `json:"user_id"`
	FamilyID  string `json:"family_id"`
	Status    string `json:"status"`
	ExpiresAt int64  `json:"expires_at"`
}

const rotateScript = `
local raw = redis.call('GET', KEYS[1])
if not raw then return {'EXPIRED', '', '', ''} end
local ok, session = pcall(cjson.decode, raw)
if not ok then return {'EXPIRED', '', '', ''} end
local ttl = tonumber(ARGV[3])
if session.status ~= 'active' then
  local tokens = redis.call('SMEMBERS', KEYS[2])
  for _, value in ipairs(tokens) do
    redis.call('DEL', 'refresh:token:' .. value)
  end
  redis.call('DEL', KEYS[2])
  local jtis = redis.call('SMEMBERS', KEYS[3])
  for _, value in ipairs(jtis) do
    local key = 'blacklist:jti:' .. value
    redis.call('SET', key, '1')
    redis.call('EXPIRE', key, ttl)
  end
  redis.call('DEL', KEYS[3])
  return {'REUSE', tostring(session.family_id), tostring(session.user_id), tostring(session.expires_at)}
end
local used = {status = 'used', user_id = session.user_id, family_id = session.family_id, expires_at = session.expires_at}
local newKey = 'refresh:token:' .. ARGV[1]
redis.call('SET', KEYS[1], cjson.encode(used))
redis.call('EXPIRE', KEYS[1], ttl)
redis.call('SET', newKey, ARGV[2])
redis.call('EXPIRE', newKey, ttl)
redis.call('SADD', KEYS[2], ARGV[1])
redis.call('EXPIRE', KEYS[2], ttl)
redis.call('EXPIRE', KEYS[3], ttl)
return {'OK', tostring(session.family_id), tostring(session.user_id), tostring(session.expires_at)}
`

func tokenKey(hash string) string          { return "refresh:token:" + hash }
func familyTokensKey(family string) string { return "refresh:family:" + family + ":tokens" }
func familyJTIsKey(family string) string   { return "refresh:family:" + family + ":jti" }

func (c *Client) IssueRefresh(ctx context.Context, userID string, ttl time.Duration) (string, string, error) {
	token, err := crypto.RandomToken(48)
	if err != nil {
		return "", "", err
	}
	hash := crypto.HashString(token)
	family := uuid.NewString()
	session := RefreshSession{
		UserID:    userID,
		FamilyID:  family,
		Status:    "active",
		ExpiresAt: time.Now().Add(ttl).Unix(),
	}
	raw, err := json.Marshal(session)
	if err != nil {
		return "", "", err
	}
	pipe := c.rdb.TxPipeline()
	pipe.Set(ctx, tokenKey(hash), raw, ttl)
	pipe.Set(ctx, "refresh:familyof:"+hash, family, ttl)
	pipe.SAdd(ctx, familyTokensKey(family), hash)
	pipe.Expire(ctx, familyTokensKey(family), ttl)
	pipe.SAdd(ctx, familyJTIsKey(family), "pending")
	pipe.Expire(ctx, familyJTIsKey(family), ttl)
	if _, err := pipe.Exec(ctx); err != nil {
		return "", "", err
	}
	return token, family, nil
}

func (c *Client) FamilyForToken(ctx context.Context, token string) (string, error) {
	if token == "" {
		return "", models.ErrTokenExpired
	}
	return c.rdb.Get(ctx, "refresh:familyof:"+crypto.HashString(token)).Result()
}

func (c *Client) RotateRefresh(ctx context.Context, token string, ttl time.Duration) (string, string, string, error) {
	if token == "" {
		return "", "", "", models.ErrTokenExpired
	}
	oldHash := crypto.HashString(token)
	family, err := c.rdb.Get(ctx, "refresh:familyof:"+oldHash).Result()
	if err != nil {
		return "", "", "", models.ErrTokenExpired
	}
	currentRaw, err := c.rdb.Get(ctx, tokenKey(oldHash)).Bytes()
	if err != nil {
		return "", "", "", models.ErrTokenExpired
	}
	var current RefreshSession
	if err := json.Unmarshal(currentRaw, &current); err != nil {
		return "", "", "", models.ErrTokenExpired
	}
	if current.FamilyID != family || current.ExpiresAt <= time.Now().Unix() {
		return "", "", "", models.ErrTokenExpired
	}
	newToken, err := crypto.RandomToken(48)
	if err != nil {
		return "", "", "", err
	}
	newHash := crypto.HashString(newToken)
	newRaw, err := json.Marshal(RefreshSession{
		UserID:    current.UserID,
		FamilyID:  family,
		Status:    "active",
		ExpiresAt: time.Now().Add(ttl).Unix(),
	})
	if err != nil {
		return "", "", "", err
	}
	ttlSeconds := int64(ttl / time.Second)
	if ttlSeconds < 1 {
		ttlSeconds = 1
	}
	result, err := c.rdb.Eval(ctx, rotateScript, []string{
		tokenKey(oldHash),
		familyTokensKey(family),
		familyJTIsKey(family),
	}, newHash, string(newRaw), ttlSeconds).Slice()
	if err != nil {
		return "", "", "", err
	}
	if len(result) < 4 {
		return "", "", "", fmt.Errorf("respuesta inválida de Redis")
	}
	status := fmt.Sprint(result[0])
	userID := fmt.Sprint(result[2])
	if status == "REUSE" {
		_ = c.RevokeFamily(ctx, family)
		return "", "", "", models.ErrTokenReuse
	}
	if status != "OK" {
		return "", "", "", models.ErrTokenExpired
	}
	pipe := c.rdb.TxPipeline()
	pipe.Set(ctx, "refresh:familyof:"+newHash, family, ttl)
	pipe.SRem(ctx, familyJTIsKey(family), "pending")
	pipe.Expire(ctx, familyJTIsKey(family), ttl)
	_, _ = pipe.Exec(ctx)
	return newToken, family, userID, nil
}

func (c *Client) BindAccessJTI(ctx context.Context, family, jti string, ttl time.Duration) error {
	pipe := c.rdb.TxPipeline()
	pipe.SAdd(ctx, familyJTIsKey(family), jti)
	pipe.SRem(ctx, familyJTIsKey(family), "pending")
	pipe.Expire(ctx, familyJTIsKey(family), ttl)
	_, err := pipe.Exec(ctx)
	return err
}

func (c *Client) RevokeFamily(ctx context.Context, family string) error {
	if family == "" {
		return nil
	}
	tokens, err := c.rdb.SMembers(ctx, familyTokensKey(family)).Result()
	if err != nil {
		return err
	}
	jtis, err := c.rdb.SMembers(ctx, familyJTIsKey(family)).Result()
	if err != nil {
		return err
	}
	pipe := c.rdb.TxPipeline()
	for _, token := range tokens {
		pipe.Del(ctx, tokenKey(token))
	}
	for _, jti := range jtis {
		if jti != "pending" {
			pipe.Set(ctx, "blacklist:jti:"+jti, "1", 24*time.Hour)
		}
	}
	for _, token := range tokens {
		pipe.Del(ctx, "refresh:familyof:"+token)
	}
	pipe.Del(ctx, familyTokensKey(family), familyJTIsKey(family))
	_, err = pipe.Exec(ctx)
	return err
}

func (c *Client) BlacklistJTI(ctx context.Context, jti string, ttl time.Duration) error {
	if jti == "" {
		return nil
	}
	return c.rdb.Set(ctx, "blacklist:jti:"+jti, "1", ttl).Err()
}

func (c *Client) IsBlacklisted(ctx context.Context, jti string) (bool, error) {
	count, err := c.rdb.Exists(ctx, "blacklist:jti:"+jti).Result()
	return count > 0, err
}

func (c *Client) StoreMFAChallenge(ctx context.Context, userID, challengeID string, ttl time.Duration) error {
	return c.rdb.Set(ctx, "mfa:challenge:"+challengeID, userID, ttl).Err()
}

func (c *Client) ConsumeMFAChallenge(ctx context.Context, challengeID string) (string, error) {
	value, err := c.rdb.GetDel(ctx, "mfa:challenge:"+challengeID).Result()
	if err != nil {
		return "", models.ErrUnauthorized
	}
	return value, nil
}

func (c *Client) ConsumeTOTPCode(ctx context.Context, userID, code string) error {
	key := "totp:used:" + userID + ":" + code
	ok, err := c.rdb.SetNX(ctx, key, "1", 90*time.Second).Result()
	if err != nil {
		return err
	}
	if !ok {
		return models.ErrConflict
	}
	return nil
}
