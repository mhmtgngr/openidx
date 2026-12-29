package commands

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	goredis "github.com/redis/go-redis/v9"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
	"go.uber.org/zap"

	"github.com/openidx/openidx/cmd/openidx/userclient"
	"github.com/openidx/openidx/internal/access"
	"github.com/openidx/openidx/internal/common/config"
	"github.com/openidx/openidx/internal/common/database"
	"github.com/openidx/openidx/internal/common/middleware"
	"github.com/openidx/openidx/internal/common/orgctx"
	"github.com/openidx/openidx/internal/common/testsupport"
	"github.com/openidx/openidx/internal/governance"
	"github.com/openidx/openidx/internal/migrations"
	"github.com/openidx/openidx/internal/portal"
	"github.com/openidx/openidx/internal/vault"
)

// `openidx apps`, `requests` and `ssh` against the handlers that serve them:
// the portal, governance and access routes over the migrated schema, behind
// the token check each service mounts. Only the ssh program is replaced.

const cliOrg = "00000000-0000-0000-0000-000000000010"

type cliServer struct {
	t      *testing.T
	db     *database.PostgresDB
	ctx    context.Context
	key    *rsa.PrivateKey
	url    string
	issuer string
	// kid is the server's own: the shared token check keeps keys by their id.
	kid string
}

func newCLIServer(t *testing.T) *cliServer {
	t.Helper()
	dsn, ok := testsupport.ScratchDatabase(t)
	if !ok {
		dsn = startPostgres(t)
	}
	gin.SetMode(gin.TestMode)
	db, err := database.NewPostgres(dsn)
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })
	require.NoError(t, migrations.NewMigrator(db.Pool.Raw(), zap.NewNop()).MigrateTo(context.Background(), -1))

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	kid := "cli-" + base64.RawURLEncoding.EncodeToString(key.N.Bytes()[:9])
	jwks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(middleware.JWKS{Keys: []middleware.JWKSKey{{
			Kty: "RSA", Use: "sig", Alg: "RS256", Kid: kid,
			N: base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
			E: base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
		}}})
	}))
	t.Cleanup(jwks.Close)

	mini := miniredis.RunT(t)
	rc := goredis.NewClient(&goredis.Options{Addr: mini.Addr()})
	t.Cleanup(func() { _ = rc.Close() })
	redis := &database.RedisClient{Client: rc}

	s := &cliServer{t: t, db: db, key: key, issuer: "https://openidx.example.test", kid: kid,
		ctx: orgctx.With(context.Background(), orgctx.Org{ID: cliOrg})}
	cfg := &config.Config{OAuthJWKSURL: jwks.URL, OAuthIssuer: s.issuer, StepUpGate: "enforce"}

	router := gin.New()
	// The organization the tenant resolver would bind.
	router.Use(func(c *gin.Context) {
		c.Request = c.Request.WithContext(orgctx.With(c.Request.Context(), orgctx.Org{ID: cliOrg}))
		c.Next()
	})
	identity := router.Group("/api/v1/identity")
	identity.Use(middleware.SoftAuth(jwks.URL))
	portal.RegisterRoutes(identity, portal.NewService(db, zap.NewNop()))
	governance.RegisterRoutes(router, governance.NewService(db, redis, cfg, zap.NewNop()))
	accessService := access.NewService(db, redis, cfg, zap.NewNop())
	ring, err := vault.KeyringFromConfig(vault.KeyConfig{
		KEK: base64.StdEncoding.EncodeToString([]byte("cli-test-kek-0123456789abcdefghi")),
	})
	require.NoError(t, err)
	vaultService, err := vault.NewService(db, ring, nil, time.Minute, zap.NewNop())
	require.NoError(t, err)
	accessService.SetVaultService(vaultService)
	access.RegisterRoutes(router, accessService, middleware.Auth(jwks.URL))

	srv := httptest.NewServer(router)
	t.Cleanup(srv.Close)
	s.url = srv.URL
	return s
}

// startPostgres is where no server with a database of its own is configured.
func startPostgres(t *testing.T) string {
	t.Helper()
	ctx := context.Background()
	c := testsupport.RunOrSkip(t, "postgres:16-alpine", func() (testcontainers.Container, error) {
		return testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
			ContainerRequest: testcontainers.ContainerRequest{
				Image:        "postgres:16-alpine",
				ExposedPorts: []string{"5432/tcp"},
				Env:          map[string]string{"POSTGRES_PASSWORD": "test"},
				WaitingFor: wait.ForLog("database system is ready to accept connections").
					WithOccurrence(2).WithStartupTimeout(30 * time.Second),
			},
			Started: true,
		})
	})
	t.Cleanup(func() { _ = c.Terminate(context.Background()) })
	endpoint, err := c.PortEndpoint(ctx, "5432/tcp", "")
	require.NoError(t, err)
	return "postgres://postgres:test@" + endpoint + "/postgres?sslmode=disable"
}

func (s *cliServer) exec(sql string, args ...any) {
	s.t.Helper()
	_, err := s.db.Pool.Exec(s.ctx, sql, args...)
	require.NoError(s.t, err, sql)
}

func (s *cliServer) scalar(sql string, args ...any) string {
	s.t.Helper()
	var out string
	require.NoError(s.t, s.db.Pool.QueryRow(s.ctx, sql, args...).Scan(&out), sql)
	return out
}

// person is a user with a login session and an access token on it.
type person struct{ id, session, token string }

func (s *cliServer) person(name string, roles ...string) person {
	s.t.Helper()
	p := person{id: s.scalar(`INSERT INTO users (org_id, username, email, enabled)
		VALUES ($1, $2::text, $2::text || '@example.test', true) RETURNING id::text`, cliOrg, name)}
	p.session = s.scalar(`INSERT INTO sessions (user_id, org_id, client_id, expires_at)
		VALUES ($1, $2, 'openidx-cli', NOW() + interval '1 hour') RETURNING id::text`, p.id, cliOrg)
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"iss": s.issuer, "sub": p.id, "sid": p.session, "client_id": "openidx-cli",
		"roles": append([]string{}, roles...), middleware.OrgIDClaim: cliOrg, middleware.APIAccessClaim: true,
		"iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix(),
	})
	tok.Header["kid"], tok.Header["typ"] = s.kid, middleware.AccessTokenType
	signed, err := tok.SignedString(s.key)
	require.NoError(s.t, err)
	p.token = signed
	return p
}

func (s *cliServer) verifySecondFactor(p person) {
	s.exec(`UPDATE sessions SET mfa_verified_at = NOW() WHERE id = $1`, p.session)
}

// run runs one command as p, with what a sign-in would have left on disk.
func (s *cliServer) run(p person, cmd *cobra.Command, args ...string) (string, error) {
	s.t.Helper()
	config := s.t.TempDir()
	s.t.Setenv("XDG_CONFIG_HOME", config)
	s.t.Setenv("HOME", config) // where the configuration directory is on macOS
	store, err := userclient.DefaultStore()
	require.NoError(s.t, err)
	require.NoError(s.t, store.Save(&userclient.Session{
		Server: s.url, AccessToken: p.token, ExpiresAt: time.Now().Add(time.Hour),
	}))
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetIn(strings.NewReader(""))
	cmd.SetArgs(args)
	err = cmd.ExecuteContext(context.Background())
	return out.String(), err
}

func TestCLIAppsAndRequestsAgainstTheServer(t *testing.T) {
	s := newCLIServer(t)
	dana, other := s.person("cli-dana"), s.person("cli-other")
	app := s.scalar(`INSERT INTO applications (org_id, client_id, name, type, base_url)
		VALUES ($1, 'cli-wiki', 'Wiki', 'web', 'https://wiki.example.test') RETURNING id::text`, cliOrg)
	s.exec(`INSERT INTO user_application_assignments (user_id, application_id, org_id) VALUES ($1, $2, $3)`,
		dana.id, app, cliOrg)

	out, err := s.run(dana, NewAppsCommand())
	require.NoError(t, err, out)
	assert.Contains(t, out, "Wiki")
	assert.Contains(t, out, "https://wiki.example.test")
	out, err = s.run(other, NewAppsCommand())
	require.NoError(t, err, out)
	assert.Contains(t, out, "You have no applications.")

	out, err = s.run(dana, NewRequestsCommand(), "create", "--type", "role", "--name", "auditor",
		"--reason", "quarterly review", "--duration", "4h")
	require.NoError(t, err, out)
	assert.Contains(t, out, "for auditor is pending")
	out, err = s.run(dana, NewRequestsCommand())
	require.NoError(t, err, out)
	assert.Contains(t, out, "auditor")
	out, err = s.run(other, NewRequestsCommand())
	require.NoError(t, err, out)
	assert.Contains(t, out, "You have no access requests.")

	// The server refuses, and the command says so.
	out, err = s.run(dana, NewRequestsCommand(), "create", "--type", "role")
	require.Error(t, err, out)
	assert.Contains(t, err.Error(), "400")
	// A token for the same person that another key signed.
	otherKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	parsed, _, err := jwt.NewParser().ParseUnverified(dana.token, jwt.MapClaims{})
	require.NoError(t, err)
	forged := dana
	forged.token, err = parsed.SignedString(otherKey)
	require.NoError(t, err)
	for _, cmd := range []*cobra.Command{NewAppsCommand(), NewRequestsCommand()} {
		out, err = s.run(forged, cmd)
		require.Error(t, err, out)
		assert.Contains(t, err.Error(), "the sign-in has ended")
	}
}

func TestCLISSHAgainstTheServer(t *testing.T) {
	s := newCLIServer(t)
	admin, dana := s.person("cli-admin", "admin"), s.person("cli-ssh")
	// The organization's certificate authority, made through its own route.
	s.verifySecondFactor(admin)
	req, err := http.NewRequest(http.MethodPost, s.url+"/api/v1/access/pam/ssh-ca/init", nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+admin.token)
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	require.Less(t, resp.StatusCode, 300, "ssh-ca init: %s", body)

	entry := func(name string) string {
		id := s.scalar(`INSERT INTO pam_entries (org_id, name, entry_type, hostname, port, username, reach_mode,
				require_approval, record_session)
			VALUES ($1, $2::text, 'ssh', $2::text || '.example.test', 22, 'deploy', 'direct', false, false)
			RETURNING id::text`, cliOrg, name)
		s.exec(`INSERT INTO pam_entry_grants (org_id, entry_id, principal_type, principal_id, actions)
			VALUES ($1, $2, 'user', $3, '{view,connect}')`, cliOrg, id, dana.id)
		return id
	}
	entry("open-host")
	ruled := entry("ruled-host")
	s.exec(`INSERT INTO ssh_command_rules (org_id, name, scope_type, scope_value, match_type, pattern, action)
		VALUES ($1, 'no reboot', 'entry', $2, 'prefix', 'reboot', 'block')`, cliOrg, ruled)

	// ssh is replaced by a script that records its arguments and the
	// certificate it was handed.
	bin := t.TempDir()
	record := filepath.Join(bin, "ran")
	require.NoError(t, os.WriteFile(filepath.Join(bin, "ssh"), []byte("#!/bin/sh\n"+
		`echo "$@" > "`+record+`"`+"\n"+`cut -d' ' -f1 "$2-cert.pub" >> "`+record+`"`+"\n"), 0o700))
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	ran := func() string {
		raw, err := os.ReadFile(record)
		if os.IsNotExist(err) {
			return ""
		}
		require.NoError(t, err)
		return string(raw)
	}

	// The password alone is not enough where the step-up gate enforces.
	out, err := s.run(dana, NewSSHCommand(), "open-host")
	require.Error(t, err, out)
	assert.Contains(t, err.Error(), "second factor")
	assert.Contains(t, err.Error(), "openidx login --fresh")
	assert.Empty(t, ran(), "ssh ran without a certificate")

	s.verifySecondFactor(dana)

	out, err = s.run(dana, NewSSHCommand(), "ruled-host")
	require.Error(t, err, out)
	assert.Contains(t, err.Error(), "rules on which commands may run")
	assert.Empty(t, ran(), "ssh ran for an entry with command rules")

	out, err = s.run(dana, NewSSHCommand(), "-l", "root", "elsewhere.example.test")
	require.Error(t, err, out)
	assert.Contains(t, err.Error(), "no connect access")
	assert.Empty(t, ran(), "ssh ran for a host that was not granted")

	out, err = s.run(dana, NewSSHCommand(), "open-host")
	require.NoError(t, err, out)
	got := ran()
	assert.Contains(t, got, "-l deploy")
	assert.Contains(t, got, "-- open-host.example.test")
	assert.Contains(t, got, "ssh-ed25519-cert-v01@openssh.com")
}
