package access

import (
	"context"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/prometheus/client_golang/prometheus"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/database"
	"github.com/openidx/openidx/internal/common/orgctx"
)

// agentFleetCollector exposes the state of the installation's agents:
//
//	openidx_agents_by_state{state}       enrolled agents by status
//	openidx_tunnel_policy_pending        active devices that report a tunnel
//	                                     and do not run their current policy
//	openidx_tunnel_policy_gaps{gap}      active devices that cannot enforce
//	                                     that part of the policy
//
// The counts are read at most every 30 seconds. A read that fails repeats the
// last ones.
type agentFleetCollector struct {
	db     *database.PostgresDB
	logger *zap.Logger

	mu   sync.Mutex
	at   time.Time
	last agentFleetCounts
}

type agentFleetCounts struct {
	states  map[string]int
	gaps    map[string]int
	pending int
}

var (
	agentsByStateDesc = prometheus.NewDesc("openidx_agents_by_state",
		"Enrolled agents by status.", []string{"state"}, nil)
	tunnelPolicyPendingDesc = prometheus.NewDesc("openidx_tunnel_policy_pending",
		"Active devices that report a tunnel status and do not run their current tunnel policy.", nil, nil)
	tunnelPolicyGapsDesc = prometheus.NewDesc("openidx_tunnel_policy_gaps",
		"Active devices that report they cannot enforce this part of the tunnel policy.", []string{"gap"}, nil)

	registerFleetCollector sync.Once
)

// RegisterAgentFleetCollector registers the collector, once per process.
func RegisterAgentFleetCollector(db *database.PostgresDB, logger *zap.Logger) {
	if db == nil || db.Pool == nil {
		return
	}
	registerFleetCollector.Do(func() {
		prometheus.MustRegister(&agentFleetCollector{db: db, logger: logger})
	})
}

func (a *agentFleetCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- agentsByStateDesc
	ch <- tunnelPolicyPendingDesc
	ch <- tunnelPolicyGapsDesc
}

func (a *agentFleetCollector) Collect(ch chan<- prometheus.Metric) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if time.Since(a.at) >= 30*time.Second {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		counts, err := countAgentFleet(ctx, a.db)
		if err != nil {
			a.logger.Debug("agent fleet metrics: count failed", zap.Error(err))
		} else {
			a.last, a.at = counts, time.Now()
		}
	}
	if a.last.states == nil {
		return // nothing read yet: no series rather than zeros
	}
	gauge := func(d *prometheus.Desc, n int, labels ...string) {
		ch <- prometheus.MustNewConstMetric(d, prometheus.GaugeValue, float64(n), labels...)
	}
	for state, n := range a.last.states {
		gauge(agentsByStateDesc, n, state)
	}
	gauge(tunnelPolicyPendingDesc, a.last.pending)
	for gap := range tunnelPolicyGaps {
		gauge(tunnelPolicyGapsDesc, a.last.gaps[gap], gap)
	}
}

func countAgentFleet(ctx context.Context, db *database.PostgresDB) (agentFleetCounts, error) {
	c := agentFleetCounts{states: map[string]int{"active": 0}, gaps: map[string]int{}}
	bypass := orgctx.WithBypassRLS(ctx)
	count := func(into map[string]int, sql string) error {
		rows, err := db.Pool.Query(bypass, sql)
		if err != nil {
			return err
		}
		var key string
		var n int
		_, err = pgx.ForEachRow(rows, []any{&key, &n}, func() error { into[key] = n; return nil })
		return err
	}
	//orgscope:ignore install-wide metric: counts across every organization's devices, no row leaves the query
	if err := count(c.states, `SELECT status, count(*) FROM enrolled_agents GROUP BY status`); err != nil {
		return c, err
	}
	//orgscope:ignore install-wide metric: counts across every organization's devices, no row leaves the query
	if err := count(c.gaps, `
		SELECT gap, count(*) FROM enrolled_agents, jsonb_array_elements_text(tunnel_status->'policy_gaps') AS gap
		 WHERE status = 'active' AND jsonb_typeof(tunnel_status->'policy_gaps') = 'array' GROUP BY gap`); err != nil {
		return c, err
	}
	// What is current differs per organization, and per device with its tags.
	orgs := map[string]int{}
	//orgscope:ignore install-wide metric: the organizations that have a device with a tunnel; each one's policy is then read in its own scope
	if err := count(orgs, `
		SELECT org_id::text, count(*) FROM enrolled_agents
		 WHERE status = 'active' AND tunnel_status IS NOT NULL AND org_id IS NOT NULL GROUP BY org_id`); err != nil {
		return c, err
	}
	for id := range orgs {
		octx := orgctx.With(ctx, orgctx.Org{ID: id})
		policy, err := loadOrgTunnelPolicy(octx, db, id)
		if err != nil {
			return c, err
		}
		d, err := countTunnelPolicyDevices(octx, db, id, policy)
		if err != nil {
			return c, err
		}
		c.pending += d.Pending
	}
	return c, nil
}
