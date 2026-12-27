package access

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/prometheus/client_golang/prometheus"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/config"
	"github.com/openidx/openidx/internal/common/orgctx"
	"github.com/openidx/openidx/internal/migrations"
)

// The tunnel policy a device receives and the one it reports applying, on the
// migrated schema: the defaults, the corporate ranges once the block is on,
// the version moving with them, the applied version stored by a report, and
// the applied/pending counts and per-device state the console reads.
func TestTunnelPolicyDeliveryAndRolloutOnTheMigratedSchema(t *testing.T) {
	db, cleanup := setupTestDB(t)
	if db == nil {
		t.SkipNow()
	}
	t.Cleanup(cleanup)
	bg := context.Background()
	if err := migrations.NewMigrator(db.Pool.Raw(), zap.NewNop()).MigrateTo(bg, -1); err != nil {
		t.Fatalf("migrate to latest: %v", err)
	}
	const org = "00000000-0000-0000-0000-000000000010"
	ctx := orgctx.With(bg, orgctx.Org{ID: org})

	// No row: the defaults, with no ranges.
	p, err := loadAgentNetworkPolicy(ctx, db, org)
	if err != nil {
		t.Fatalf("load default policy: %v", err)
	}
	if p.AlwaysOn || !p.SplitTunnel || p.BlockDirectCorporateCIDRs || len(p.CorporateCIDRs) != 0 || !isPolicyVersion(p.Version) {
		t.Fatalf("default policy = %+v", p)
	}
	defaultVersion := p.Version

	// Two network resources, one disabled; and a web app that is not one.
	var netApp, offApp string
	if err := db.Pool.QueryRow(ctx, `INSERT INTO applications (client_id, name, type, kind, org_id)
		VALUES ('net-tp', 'File servers', 'network', 'network', $1) RETURNING id::text`, org).Scan(&netApp); err != nil {
		t.Fatalf("seed network app: %v", err)
	}
	if err := db.Pool.QueryRow(ctx, `INSERT INTO applications (client_id, name, type, kind, org_id, enabled)
		VALUES ('net-off', 'Old lab', 'network', 'network', $1, false) RETURNING id::text`, org).Scan(&offApp); err != nil {
		t.Fatalf("seed disabled network app: %v", err)
	}
	for _, q := range []struct {
		id, cidrs, hosts string
	}{
		{netApp, `{10.0.0.0/16,10.0.0.128/25}`, `{fs1.corp.example,192.168.1.7}`},
		{offApp, `{172.16.0.0/12}`, `{}`},
	} {
		if _, err := db.Pool.Exec(ctx, `INSERT INTO network_targets (application_id, org_id, hosts, cidrs)
			VALUES ($1, $2, $3::text[], $4::cidr[])`, q.id, org, q.hosts, q.cidrs); err != nil {
			t.Fatalf("seed target: %v", err)
		}
	}

	// The block off: the ranges are not sent and do not move the version.
	p, _ = loadAgentNetworkPolicy(ctx, db, org)
	if len(p.CorporateCIDRs) != 0 || p.Version != defaultVersion {
		t.Errorf("with the block off the policy carries %v, version %s (default %s)", p.CorporateCIDRs, p.Version, defaultVersion)
	}

	if _, err := db.Pool.Exec(ctx, `INSERT INTO org_network_policy (org_id, always_on, block_direct_corporate_cidrs, tunnel_scope)
		VALUES ($1, true, true, 'all')`, org); err != nil {
		t.Fatalf("set policy: %v", err)
	}
	p, err = loadAgentNetworkPolicy(ctx, db, org)
	if err != nil {
		t.Fatalf("load policy: %v", err)
	}
	if want := []string{"10.0.0.0/16", "192.168.1.7/32"}; !reflect.DeepEqual(p.CorporateCIDRs, want) {
		t.Errorf("corporate ranges = %v, want %v (enabled resources only, covered ranges folded)", p.CorporateCIDRs, want)
	}
	if !p.AlwaysOn || p.Version == defaultVersion {
		t.Errorf("policy = %+v", p)
	}
	current := p.Version

	// Four devices: one applied the current version, one applied it with a part
	// it cannot enforce, one an old one, one reports no tunnel at all.
	for _, id := range []string{"agent-now", "agent-gaps", "agent-old", "agent-none"} {
		if _, err := db.Pool.Exec(ctx, `INSERT INTO enrolled_agents (agent_id, device_id, auth_token_hash, status, org_id)
			VALUES ($1, $1, 'x', 'active', $2)`, id, org); err != nil {
			t.Fatalf("seed agent: %v", err)
		}
	}
	h := NewAgentAPIHandler(zap.NewNop(), db, nil, &config.Config{})
	h.recordTunnelStatus(ctx, "agent-now", &agentTunnelStatus{State: "connected", Mode: "split", PolicyVersion: current})
	h.recordTunnelStatus(ctx, "agent-gaps", &agentTunnelStatus{State: "connected", PolicyVersion: current,
		PolicyGaps: []string{"name_resolution"}})
	h.recordTunnelStatus(ctx, "agent-old", &agentTunnelStatus{State: "degraded", PolicyVersion: defaultVersion,
		PolicyGaps: []string{"block_direct"}, LastError: "nft: not installed"})

	var stored *string
	var appliedAtSet bool
	if err := db.Pool.QueryRow(ctx, `SELECT tunnel_policy_version, tunnel_policy_applied_at IS NOT NULL
		FROM enrolled_agents WHERE agent_id = 'agent-now' AND org_id = $1`, org).Scan(&stored, &appliedAtSet); err != nil {
		t.Fatalf("read applied version: %v", err)
	}
	if stored == nil || *stored != current || !appliedAtSet {
		t.Errorf("applied version stored as %v, applied_at set %v", stored, appliedAtSet)
	}

	o, err := loadOrgTunnelPolicy(ctx, db, org)
	if err != nil {
		t.Fatalf("load org policy: %v", err)
	}
	d, err := countTunnelPolicyDevices(ctx, db, org, o)
	if err != nil || d != (tunnelPolicyDevices{Applied: 1, AppliedWithGaps: 1, Pending: 1, Unreported: 1}) {
		t.Errorf("devices = %+v, %v", d, err)
	}
	registry := prometheus.NewPedanticRegistry()
	registry.MustRegister(&agentFleetCollector{db: db, logger: zap.NewNop()})
	families, err := registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	metrics := map[string]float64{}
	for _, f := range families {
		for _, m := range f.GetMetric() {
			name := f.GetName()
			for _, l := range m.GetLabel() {
				name += " " + l.GetValue()
			}
			metrics[name] = m.GetGauge().GetValue()
		}
	}
	if want := map[string]float64{
		"openidx_agents_by_state active":             4,
		"openidx_tunnel_policy_pending":              1,
		"openidx_tunnel_policy_gaps block_direct":    1,
		"openidx_tunnel_policy_gaps full_tunnel":     0,
		"openidx_tunnel_policy_gaps name_resolution": 1,
	}; !reflect.DeepEqual(metrics, want) {
		t.Errorf("metrics = %v, want %v", metrics, want)
	}

	// The console's two reads: the policy with its rollout, and the fleet.
	gin.SetMode(gin.TestMode)
	svc := &Service{db: db, config: &config.Config{}, logger: zap.NewNop()}
	r := gin.New()
	r.Use(func(c *gin.Context) {
		c.Request = c.Request.WithContext(orgctx.With(c.Request.Context(), orgctx.Org{ID: org}))
		c.Next()
	})
	r.GET("/network-policy", svc.handleGetNetworkPolicy)
	r.GET("/agents", h.HandleListAgents)

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("GET", "/network-policy", nil))
	var pol networkPolicyView
	if err := json.Unmarshal(w.Body.Bytes(), &pol); err != nil || w.Code != http.StatusOK {
		t.Fatalf("network-policy answered %d: %s", w.Code, w.Body.String())
	}
	if pol.Version != current || pol.Devices == nil || pol.Devices.Applied != 1 || pol.Devices.Pending != 1 {
		t.Errorf("network-policy = %+v", pol)
	}

	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("GET", "/agents", nil))
	var agents []agentRecord
	if err := json.Unmarshal(w.Body.Bytes(), &agents); err != nil || w.Code != http.StatusOK {
		t.Fatalf("agents answered %d: %s", w.Code, w.Body.String())
	}
	state := map[string]string{}
	for _, a := range agents {
		state[a.AgentID] = a.TunnelPolicyState
		if a.AgentID == "agent-old" && (a.TunnelStatus == nil || a.TunnelStatus.State != "down" ||
			a.TunnelStatus.LastError != "nft: not installed" || len(a.TunnelStatus.PolicyGaps) != 1) {
			t.Errorf("agent-old's tunnel status = %+v", a.TunnelStatus)
		}
	}
	if want := map[string]string{"agent-now": "applied", "agent-gaps": "applied_with_gaps", "agent-old": "pending", "agent-none": ""}; !reflect.DeepEqual(state, want) {
		t.Errorf("policy states = %v, want %v", state, want)
	}

	// A report without a version clears the applied version.
	h.recordTunnelStatus(ctx, "agent-now", &agentTunnelStatus{State: "off"})
	if err := db.Pool.QueryRow(ctx, `SELECT tunnel_policy_version, tunnel_policy_applied_at IS NOT NULL
		FROM enrolled_agents WHERE agent_id = 'agent-now' AND org_id = $1`, org).Scan(&stored, &appliedAtSet); err != nil {
		t.Fatalf("read applied version: %v", err)
	}
	if stored != nil || appliedAtSet {
		t.Errorf("after a report without a version: %v, applied_at set %v", stored, appliedAtSet)
	}
}

// The tunnel policy carries the organization's corporate ranges, so both
// routes that hand it out, /agent/config and the /agent/report answer, give
// it to an active agent only: never to a pending or suspended one, an unknown
// one, or when it cannot be read.
func TestTunnelPolicyGoesOnlyToAnActiveAgent(t *testing.T) {
	db, cleanup := setupTestDB(t)
	if db == nil {
		t.SkipNow()
	}
	t.Cleanup(cleanup)
	bg := context.Background()
	if err := migrations.NewMigrator(db.Pool.Raw(), zap.NewNop()).MigrateTo(bg, -1); err != nil {
		t.Fatalf("migrate to latest: %v", err)
	}
	const org = "00000000-0000-0000-0000-000000000010"
	ctx := orgctx.With(bg, orgctx.Org{ID: org})
	var app string
	if err := db.Pool.QueryRow(ctx, `INSERT INTO applications (client_id, name, type, kind, org_id)
		VALUES ('net-gate', 'Finance', 'network', 'network', $1) RETURNING id::text`, org).Scan(&app); err != nil {
		t.Fatalf("seed network app: %v", err)
	}
	if _, err := db.Pool.Exec(ctx, `INSERT INTO network_targets (application_id, org_id, cidrs)
		VALUES ($1, $2, '{198.51.100.0/24}')`, app, org); err != nil {
		t.Fatalf("seed target: %v", err)
	}
	if _, err := db.Pool.Exec(ctx, `INSERT INTO org_network_policy (org_id, always_on, block_direct_corporate_cidrs, tunnel_scope)
		VALUES ($1, true, true, 'all')`, org); err != nil {
		t.Fatalf("set policy: %v", err)
	}
	for _, a := range []struct{ id, status string }{
		{"gate-active", "active"}, {"gate-pending", "pending"}, {"gate-suspended", "suspended"},
	} {
		if _, err := db.Pool.Exec(ctx, `INSERT INTO enrolled_agents (agent_id, device_id, auth_token_hash, status, org_id)
			VALUES ($1, $1, $2, $3, $4)`, a.id, sha256Hex("secret-"+a.id), a.status, org); err != nil {
			t.Fatalf("seed agent: %v", err)
		}
	}

	gin.SetMode(gin.TestMode)
	h := NewAgentAPIHandler(zap.NewNop(), db, nil, &config.Config{})
	r := gin.New()
	r.GET("/agent/config", h.HandleConfig)
	r.POST("/agent/report", h.HandleReport)
	// call answers whether the route's response carried the policy, and with
	// what status.
	call := func(method, path, agentID string) (int, bool) {
		t.Helper()
		var body *strings.Reader
		if method == http.MethodPost {
			body = strings.NewReader(`{"agent_id":"` + agentID + `","results":[]}`)
		} else {
			body = strings.NewReader("")
		}
		req := httptest.NewRequest(method, path, body)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Agent-ID", agentID)
		req.Header.Set("X-Auth-Token", "secret-"+agentID)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		var out map[string]json.RawMessage
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		_, has := out["org_network_policy"]
		if has && strings.Contains(w.Body.String(), "198.51.100.0/24") != has {
			t.Errorf("%s %s for %s carried a policy without its ranges: %s", method, path, agentID, w.Body.String())
		}
		return w.Code, has
	}
	routes := []struct{ method, path string }{{http.MethodGet, "/agent/config"}, {http.MethodPost, "/agent/report"}}

	for _, rt := range routes {
		if code, has := call(rt.method, rt.path, "gate-active"); !has || code >= 300 {
			t.Errorf("%s %s for an active agent: %d, policy %v; want the policy", rt.method, rt.path, code, has)
		}
		for _, id := range []string{"gate-pending", "gate-suspended", "gate-unknown"} {
			if code, has := call(rt.method, rt.path, id); has {
				t.Errorf("%s %s for %s answered %d with the policy", rt.method, rt.path, id, code)
			}
		}
	}

	// The predicate itself: no database, no agent, an agent of another
	// organization, an agent that is not active.
	if (&AgentAPIHandler{logger: zap.NewNop()}).policyForActiveAgent(ctx, "gate-active") != nil {
		t.Error("no database gave a policy")
	}
	for _, c := range []struct {
		ctx context.Context
		id  string
	}{
		{ctx, ""},
		{bg, "gate-active"},
		{orgctx.With(bg, orgctx.Org{ID: "00000000-0000-0000-0000-0000000000ff"}), "gate-active"},
		{ctx, "gate-suspended"},
	} {
		if h.policyForActiveAgent(c.ctx, c.id) != nil {
			t.Errorf("policyForActiveAgent(%q) in org %q gave a policy", c.id, orgIDFrom(c.ctx))
		}
	}

	// A policy that cannot be read is withheld from the active agent too.
	if _, err := db.Pool.Exec(bg, `ALTER TABLE org_network_policy RENAME TO org_network_policy_gone`); err != nil {
		t.Fatalf("break the policy table: %v", err)
	}
	t.Cleanup(func() {
		_, _ = db.Pool.Exec(bg, `ALTER TABLE org_network_policy_gone RENAME TO org_network_policy`)
	})
	for _, rt := range routes {
		if code, has := call(rt.method, rt.path, "gate-active"); has || code >= 300 {
			t.Errorf("%s %s with an unreadable policy: %d, policy %v; want the answer without it", rt.method, rt.path, code, has)
		}
	}
}

// Migration 256: the tunnel scope. Scope all turns it on on every device (as
// always_on did); tagged on the devices carrying one of tunnel_tags, and a
// retag moves that device's version; off on none. The backfill maps
// always_on true to all and false to off.
func TestTunnelScopePerDeviceOnTheMigratedSchema(t *testing.T) {
	db, cleanup := setupTestDB(t)
	if db == nil {
		t.SkipNow()
	}
	t.Cleanup(cleanup)
	bg := context.Background()
	m := migrations.NewMigrator(db.Pool.Raw(), zap.NewNop())
	if err := m.MigrateTo(bg, 255); err != nil {
		t.Fatalf("migrate to 255: %v", err)
	}
	const orgOn = "00000000-0000-0000-0000-000000000010"
	var orgOff string
	if err := db.Pool.Raw().QueryRow(bg, `INSERT INTO organizations (name, slug) VALUES ('scope-off', 'scope-off') RETURNING id::text`).Scan(&orgOff); err != nil {
		t.Fatalf("seed org: %v", err)
	}
	if _, err := db.Pool.Raw().Exec(bg, `INSERT INTO org_network_policy (org_id, always_on) VALUES ($1, true), ($2, false)`, orgOn, orgOff); err != nil {
		t.Fatalf("seed pre-256 policies: %v", err)
	}
	if err := m.MigrateTo(bg, -1); err != nil {
		t.Fatalf("migrate to latest: %v", err)
	}
	for org, want := range map[string]string{orgOn: "all", orgOff: "off"} {
		var scope string
		if err := db.Pool.Raw().QueryRow(bg, `SELECT tunnel_scope FROM org_network_policy WHERE org_id = $1`, org).Scan(&scope); err != nil || scope != want {
			t.Errorf("backfill for %s = %q (%v), want %q", org, scope, err, want)
		}
	}

	const org = orgOn
	ctx := orgctx.With(bg, orgctx.Org{ID: org})
	for id, tags := range map[string]string{"dev-tagged": "{laptops,eng}", "dev-plain": "{}"} {
		if _, err := db.Pool.Exec(ctx, `INSERT INTO enrolled_agents (agent_id, device_id, auth_token_hash, status, org_id, tags)
			VALUES ($1, $1, 'x', 'active', $2, $3::text[])`, id, org, tags); err != nil {
			t.Fatalf("seed agent: %v", err)
		}
	}
	h := NewAgentAPIHandler(zap.NewNop(), db, nil, &config.Config{})
	get := func(id string) *agentNetworkPolicy {
		t.Helper()
		p := h.policyForActiveAgent(ctx, id)
		if p == nil {
			t.Fatalf("no policy for %s", id)
		}
		return p
	}

	// Scope all (the backfilled always_on=true): today's behaviour.
	if !get("dev-tagged").AlwaysOn || !get("dev-plain").AlwaysOn {
		t.Error("scope all: every device should have always_on")
	}
	allVersion := get("dev-plain").Version

	if _, err := db.Pool.Exec(ctx, `UPDATE org_network_policy SET tunnel_scope = 'tagged', always_on = false, tunnel_tags = '{eng}' WHERE org_id = $1`, org); err != nil {
		t.Fatal(err)
	}
	tagged, plain := get("dev-tagged"), get("dev-plain")
	if !tagged.AlwaysOn || plain.AlwaysOn {
		t.Errorf("scope tagged: tagged=%v plain=%v, want true/false", tagged.AlwaysOn, plain.AlwaysOn)
	}
	if tagged.Version != allVersion || plain.Version == allVersion {
		t.Errorf("versions: tagged %s plain %s all %s", tagged.Version, plain.Version, allVersion)
	}

	// Retag the plain device into the scope: its version moves.
	if _, err := db.Pool.Exec(ctx, `UPDATE enrolled_agents SET tags = '{eng}' WHERE agent_id = 'dev-plain' AND org_id = $1`, org); err != nil {
		t.Fatal(err)
	}
	if p := get("dev-plain"); !p.AlwaysOn || p.Version == plain.Version {
		t.Errorf("after retag: %+v (was %s)", p, plain.Version)
	}

	if _, err := db.Pool.Exec(ctx, `UPDATE org_network_policy SET tunnel_scope = 'off' WHERE org_id = $1`, org); err != nil {
		t.Fatal(err)
	}
	if get("dev-tagged").AlwaysOn {
		t.Error("scope off: no device should have always_on")
	}
	if _, err := db.Pool.Exec(ctx, `UPDATE org_network_policy SET tunnel_scope = 'everyone' WHERE org_id = $1`, org); err == nil {
		t.Error("the CHECK accepted tunnel_scope 'everyone'")
	}
}
