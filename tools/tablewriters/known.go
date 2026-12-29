package main

// knownUnwritten is the backlog: tables the schema creates that no production
// code writes, each with the verdict from reading the code around it.
//
// This is a shrinking list, not a suppression list. A finding absent from here
// fails the run, and an entry that no longer reproduces fails it too, so an
// entry leaves only when the table gains a writer or the table goes.
//
// Two verdicts recur and they are not the same thing:
//
//   - "read, never written" is a measurement that cannot measure. A user is
//     shown a number derived from an empty table and has no way to tell it from
//     a measured zero. These are defects.
//   - "neither read nor written" is dead schema: DDL, indexes and grants for a
//     table no code has ever touched. Harmless to a running install, and a
//     standing invitation to write a query against a table that will never have
//     rows -- which is how the first kind is born.
var knownUnwritten = map[string]string{
	"guacamole_session_requests": "superseded. A proxy route's brokered connection is a PAM entry since v213 (pam_entries.proxy_route_id), and the route's session request is a pam_entry_access_requests row on that entry: filed by POST /guacamole/connections/:routeId/request, decided by the approve and deny routes, consumed once at launch, listed by the Privileged Sessions queue, my-session-requests and the three pending-request counters (admin PAM overview, portal access overview, User Access 360). Nothing reads or writes this table any more; its rows are the last hour's requests from before the change and the history of the ones before that. Dropping it is a migration of its own, for the maintainer to time: the rows are evidence of who asked for what until then.",

	"user_risk_baselines": "read, never written. The admin console's user risk profile (internal/admin/risk_analytics.go) reads it and always takes its no-baseline branch. The one statement that wrote it, risk.Service.UpdateUserRiskBaseline, had no caller and was deleted with the rest of internal/risk's unreachable code, so the table had no rows before that either. What is missing is a job that computes the baselines, which is a feature.",

	"ai_agent_activity": "the AI-agent registry has no runtime. Nothing outside internal/admin so much as reads ai_agent_credentials, so no agent ever acts through this product and there is no moment at which activity could be recorded. Three reads present the absence as measurement -- the per-agent activity list (LIMIT 100, always empty), the 24-hour top-agents ranking (every agent 0) and the recent-failures count (always 0). Recorded rather than fixed: what is missing is the agent runtime, and writing it is a feature.",

	// site_routers has left this register: router onboarding
	// (handleRouterEnrollToken with a site_slug, Faz B6.3) writes it.

	// upstream_pools and upstream_pool_members have left this register: both are
	// written now, by the CRUD surface in internal/access/upstream_pools_handlers.go.
	//
	// Their entry said the missing half was "a CRUD surface with its own console
	// page, which is a feature", and that was right as far as it went. Building
	// it turned up a third layer neither register had named:
	// BuildEdgeRoutesForPools, the function that renders a pool into an APISIX
	// route, was called by nothing. So even a pool inserted by hand, linked to a
	// route by hand, would never have reached the data plane. The reconciler
	// converges both sets now, and TestReconcileSendsPoolBackedRoutesToTheDataPlane
	// fails if that call is removed again.
}
