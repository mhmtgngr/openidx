package oauth

import (
	"context"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/database"
	"github.com/openidx/openidx/internal/revocation"
)

// The two halves of "revoke everything this user holds", pinned together.
//
// internal/governance sets the marker when an access review revokes somebody's
// access; internal/oauth reads it here, in the check that decides whether an
// access token still works. They used to write and read DIFFERENT KEYS --
// governance wrote auth:user_revoked:<uid>, a format that came from
// internal/auth's TokenService, which no binary reaches -- so an access review
// could revoke access, record it, audit it, and leave the user's live session
// and outstanding tokens working until they expired on their own.
//
// Neither half looked wrong on its own. That is why this test writes the marker
// the way governance writes it, through the shared package, and requires THIS
// service's check to see it. If the key, the value format or the comparison
// ever separates again, this fails.

func revocationMarkerService(t *testing.T) (*Service, *miniredis.Miniredis) {
	t.Helper()
	mini := miniredis.RunT(t)
	return &Service{
		redis:  &database.RedisClient{Client: redis.NewClient(&redis.Options{Addr: mini.Addr()})},
		logger: zap.NewNop(),
	}, mini
}

func TestAnAccessReviewsRevocationReachesTheTokenCheck(t *testing.T) {
	svc, _ := revocationMarkerService(t)
	ctx := context.Background()
	const user = "22222222-0000-0000-0000-000000000001"

	issuedAt := revocation.IssuedAt{Seconds: time.Now().Add(-time.Minute).Unix()}

	// Before the review: the token is good.
	revoked, err := svc.IsAccessTokenRevoked(ctx, "some-token", user, issuedAt)
	if err != nil {
		t.Fatalf("IsAccessTokenRevoked: %v", err)
	}
	if revoked {
		t.Fatal("a token was revoked before anything revoked it")
	}

	// Exactly what internal/governance's killUserSessions does.
	if err := svc.redis.Client.Set(ctx,
		revocation.UserTokensRevokedAtKey(user),
		revocation.MarkerValue(time.Now()),
		revocation.MarkerTTL).Err(); err != nil {
		t.Fatalf("write the marker: %v", err)
	}

	revoked, err = svc.IsAccessTokenRevoked(ctx, "some-token", user, issuedAt)
	if err != nil {
		t.Fatalf("IsAccessTokenRevoked: %v", err)
	}
	if !revoked {
		t.Error("the access review revoked this user and their token still works; the marker was written where the check does not look")
	}

	// A token minted after the revocation is a fresh login and must work.
	revoked, err = svc.IsAccessTokenRevoked(ctx, "some-token", user, revocation.IssuedAt{Seconds: time.Now().Add(time.Minute).Unix()})
	if err != nil {
		t.Fatalf("IsAccessTokenRevoked: %v", err)
	}
	if revoked {
		t.Error("a token issued after the revocation was refused; re-authenticating would not help the user")
	}
}

func TestLogoutAllAndAnAccessReviewUseTheSameMarker(t *testing.T) {
	// MarkUserTokensRevoked is /oauth/logout-all's writer. Whatever it writes,
	// governance must be able to write too -- one marker, two callers.
	svc, mini := revocationMarkerService(t)
	ctx := context.Background()
	const user = "22222222-0000-0000-0000-000000000002"

	if err := svc.MarkUserTokensRevoked(ctx, user); err != nil {
		t.Fatalf("MarkUserTokensRevoked: %v", err)
	}
	key := revocation.UserTokensRevokedAtKey(user)
	v, err := mini.Get(key)
	if err != nil {
		t.Fatalf("logout-all did not write %s, so governance writing it would be writing somewhere else: %v", key, err)
	}
	if _, err := revocation.ParseMarker(v); err != nil {
		t.Errorf("logout-all wrote a value the shared parser cannot read: %v", err)
	}
	if ttl := mini.TTL(key); ttl <= 0 || ttl > revocation.MarkerTTL {
		t.Errorf("marker TTL is %v, want a positive value no greater than %v", ttl, revocation.MarkerTTL)
	}
}

func TestATokenIssuedInTheSameSecondAsTheRevocationIsRefused(t *testing.T) {
	// A token that carries only whole seconds cannot say which side of the
	// cutoff it fell on inside that second, so it is refused: a strict
	// comparison would leave a one-second window in which a token minted at the
	// very moment somebody said "revoke everything" keeps working -- which is
	// exactly when a compromised session is racing the operator.
	at := time.Unix(time.Now().Unix(), 500_000_000) // the middle of a second
	now := at.Unix()
	cutoff, err := revocation.ParseMarker(revocation.MarkerValue(at))
	if err != nil {
		t.Fatal(err)
	}
	if !cutoff.Revokes(revocation.IssuedAt{Seconds: now}) {
		t.Error("a token issued in the same second as the revocation survived it")
	}
	if cutoff.Revokes(revocation.IssuedAt{Seconds: now + 1}) {
		t.Error("a token issued after the revocation was refused")
	}
	if cutoff.Revokes(revocation.IssuedAt{}) {
		t.Error("a missing iat was treated as revoked; that would refuse tokens no one revoked")
	}
	if (revocation.Cutoff{}).Revokes(revocation.IssuedAt{Seconds: now}) {
		t.Error("an absent marker revoked a token")
	}
}

// THE SEVER PATHS, pinned to the same check.
//
// The two tests above pinned the ACCESS REVIEW to it. The paths that matter
// most were never wired at all: identity's and provisioning's deprovisionUser
// (an administrator disabling a leaver, a SCIM deprovision) and the
// access-service kill switch each published `revoked_session:<id>` markers,
// which the refresh grant honours -- and nothing else. /oauth/userinfo and
// /oauth/introspect read this marker and the per-token blacklist, so the access
// token already in the leaver's browser kept answering for the rest of its hour
// while the console showed the account disabled.
//
// That put the controls in the wrong order: a periodic certification cut
// outstanding tokens, and the kill switch you reach for on a compromised
// account did not. This drives revocation.RevokeUserTokens, which all three
// sever paths now call, through the check that decides.
func TestASeverPathsRevocationReachesTheTokenCheck(t *testing.T) {
	svc, mini := revocationMarkerService(t)
	ctx := context.Background()
	const user = "22222222-0000-0000-0000-000000000003"

	// The token in the leaver's browser, minted before anyone disabled them.
	issuedAt := revocation.IssuedAt{Seconds: time.Now().Add(-30 * time.Minute).Unix()}

	revoked, err := svc.IsAccessTokenRevoked(ctx, "leaver-token", user, issuedAt)
	if err != nil {
		t.Fatalf("IsAccessTokenRevoked: %v", err)
	}
	if revoked {
		t.Fatal("a token was revoked before anything revoked it")
	}

	// Exactly what deprovisionUser and the kill switch now do.
	if err := revocation.RevokeUserTokens(ctx, svc.redis.Client, user); err != nil {
		t.Fatalf("RevokeUserTokens: %v", err)
	}

	revoked, err = svc.IsAccessTokenRevoked(ctx, "leaver-token", user, issuedAt)
	if err != nil {
		t.Fatalf("IsAccessTokenRevoked: %v", err)
	}
	if !revoked {
		t.Error("the account was disabled and its outstanding access token still works; " +
			"the sever path is writing where /oauth/userinfo does not look")
	}

	// Same storage as the other two writers, so one marker cannot become three.
	key := revocation.UserTokensRevokedAtKey(user)
	v, err := mini.Get(key)
	if err != nil {
		t.Fatalf("the sever path did not write %s: %v", key, err)
	}
	if _, err := revocation.ParseMarker(v); err != nil {
		t.Errorf("the sever path wrote a value the shared parser cannot read: %v", err)
	}
	if ttl := mini.TTL(key); ttl <= 0 || ttl > revocation.MarkerTTL {
		t.Errorf("marker TTL is %v, want a positive value no greater than %v", ttl, revocation.MarkerTTL)
	}
}

// A nil client is an error, not a silent success.
//
// Every caller of RevokeUserTokens is best-effort by contract -- the account is
// already disabled when it runs -- so the temptation is to return nil and move
// on. That would make "Redis was not configured" indistinguishable from "the
// tokens were cut", in the one report an operator reads after firing a kill
// switch.
func TestRevokeUserTokensWithoutRedisReportsRatherThanPretending(t *testing.T) {
	if err := revocation.RevokeUserTokens(context.Background(), nil, "some-user"); err == nil {
		t.Error("RevokeUserTokens with no client returned nil: the caller would record a severance that did not happen")
	}
}

func TestLogoutAllSignalsTheCut(t *testing.T) {
	svc, _ := revocationMarkerService(t)
	ctx := context.Background()
	sub := svc.redis.RevocationDB().Subscribe(ctx, revocation.CutChannel)
	t.Cleanup(func() { _ = sub.Close() })
	if _, err := sub.Receive(ctx); err != nil {
		t.Fatal(err)
	}
	if err := svc.MarkUserTokensRevoked(ctx, "22222222-0000-0000-0000-000000000009"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-sub.Channel():
	case <-time.After(2 * time.Second):
		t.Error("logout-all was not signalled to the proxy replicas")
	}
}
