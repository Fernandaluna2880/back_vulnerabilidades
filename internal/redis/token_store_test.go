package redis

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	goredis "github.com/redis/go-redis/v9"

	"cyberpulse/backend/internal/crypto"
	"cyberpulse/backend/internal/models"
)

func newTestClient(t *testing.T) (*Client, *miniredis.Miniredis) {
	t.Helper()
	server := miniredis.RunT(t)
	return &Client{rdb: goredis.NewClient(&goredis.Options{Addr: server.Addr()})}, server
}

func TestRefreshRotationPreservesSessionIdentity(t *testing.T) {
	client, server := newTestClient(t)
	defer client.Close()
	ctx := context.Background()
	userID := "5c9f0d4e-9c1a-4f2b-8d3e-7a6b5c4d3e2f"

	token, family, err := client.IssueRefresh(ctx, userID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	rotated, family2, user2, err := client.RotateRefresh(ctx, token, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if family2 != family || user2 != userID {
		t.Fatalf("identidad perdida en la primera rotación: family=%s user=%s", family2, user2)
	}

	rotatedAgain, family3, user3, err := client.RotateRefresh(ctx, rotated, time.Hour)
	if err != nil {
		t.Fatalf("la segunda rotación falló: %v", err)
	}
	if family3 != family || user3 != userID {
		t.Fatalf("identidad perdida en la segunda rotación: family=%s user=%s", family3, user3)
	}

	ttl := server.TTL(tokenKey(crypto.HashString(rotatedAgain)))
	if ttl <= 0 || ttl > time.Hour+time.Minute {
		t.Fatalf("TTL de refresh inesperado: %s", ttl)
	}

	if _, _, _, err := client.RotateRefresh(ctx, token, time.Hour); !errors.Is(err, models.ErrTokenReuse) {
		t.Fatalf("reuso no detectado: %v", err)
	}
}

func TestRefreshBlacklistAndMFAChallenge(t *testing.T) {
	client, _ := newTestClient(t)
	defer client.Close()
	ctx := context.Background()

	if err := client.BlacklistJTI(ctx, "jti-1", time.Minute); err != nil {
		t.Fatal(err)
	}
	blacklisted, err := client.IsBlacklisted(ctx, "jti-1")
	if err != nil || !blacklisted {
		t.Fatalf("JTI no incluido en blacklist: %v %t", err, blacklisted)
	}

	if err := client.StoreMFAChallenge(ctx, "user-1", "challenge-1", time.Minute); err != nil {
		t.Fatal(err)
	}
	userID, err := client.ConsumeMFAChallenge(ctx, "challenge-1")
	if err != nil || userID != "user-1" {
		t.Fatalf("challenge MFA inválido: %v %q", err, userID)
	}
	if _, err := client.ConsumeMFAChallenge(ctx, "challenge-1"); err == nil {
		t.Fatal("el challenge MFA fue consumido dos veces")
	}
}
