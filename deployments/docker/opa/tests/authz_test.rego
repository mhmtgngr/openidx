package openidx.authz_test

import future.keywords.if

import data.openidx.authz

# Both halves of the rules authz.rego grants on, with the input shape
# internal/common/opa.Input sends: the caller's claims, the method, the path
# and the resource type inferred from the matched route. A rule that grants
# what it names and refuses what it does not name passes; one that grants
# nothing, or everything, fails a half.
#
# These live outside policies/ on purpose: the compose stack and the chart
# serve that directory, and a test file there would be loaded into the
# running OPA. CI runs them with `opa test policies tests`.

caller(roles, method, path, resource_type) := {
	"user": {"id": "u-1", "roles": roles, "authenticated": true},
	"method": method,
	"path": path,
	"resource": {"type": resource_type},
}

test_an_admin_may_do_anything if {
	authz.allow with input as caller(["admin"], "DELETE", "/api/v1/users/u-9", "user")
}

test_a_plain_user_may_not_read_an_admin_resource if {
	not authz.allow with input as caller(["user"], "GET", "/api/v1/users", "user")
}

test_nobody_is_allowed_by_default if {
	not authz.allow with input as caller([], "GET", "/api/v1/policies", "policy")
}

test_an_operator_may_read_but_not_write if {
	authz.allow with input as caller(["operator"], "GET", "/api/v1/policies", "policy")
	not authz.allow with input as caller(["operator"], "DELETE", "/api/v1/policies/p-1", "policy")
}

test_the_rbac_table_grants_only_its_own_method if {
	authz.allow with input as caller(["app-admin"], "POST", "/api/v1/applications", "application")
	not authz.allow with input as caller(["app-viewer"], "POST", "/api/v1/applications", "application")
}

test_the_rbac_table_grants_only_its_own_resource if {
	authz.allow with input as caller(["user-admin"], "PUT", "/api/v1/users/u-9", "user")
	not authz.allow with input as caller(["user-admin"], "PUT", "/api/v1/applications/a-1", "application")
}

test_helpdesk_updates_users_but_does_not_delete_them if {
	authz.allow with input as caller(["helpdesk"], "PUT", "/api/v1/users/u-9", "user")
	not authz.allow with input as caller(["helpdesk"], "DELETE", "/api/v1/users/u-9", "user")
}

test_an_auditor_reads_events_but_writes_none if {
	authz.allow with input as caller(["auditor"], "GET", "/api/v1/events", "event")
	not authz.allow with input as caller(["auditor"], "POST", "/api/v1/events", "event")
}

test_a_signed_in_user_reaches_the_catalogue_and_nobody_does_not if {
	route := "/api/v1/applications"
	authz.allow with input as on_route(["user"], "GET", route, route)
	not authz.allow with input as on_route(["user"], "POST", route, route)
	not authz.allow with input as {
		"user": {"id": "", "roles": ["user"], "authenticated": false},
		"method": "GET",
		"path": route,
		"resource": {"type": "application", "route": route},
	}
}

test_the_path_a_caller_writes_opens_nothing if {
	not authz.allow with input as on_route(["user"], "GET", "/api/v1/users/notifications", "/api/v1/users/:id")
}

# A service account's key and an application's own token carry no user.
machine(method, route) := {
	"user": {"id": "", "roles": ["service_account"], "authenticated": true, "machine": true},
	"method": method,
	"path": route,
	"resource": {"type": "User", "route": route},
}

test_an_identity_provider_provisions_and_a_person_does_not if {
	authz.allow with input as machine("POST", "/scim/v2/Users")
	authz.allow with input as machine("DELETE", "/scim/v2/Groups/:id")
	not authz.allow with input as on_route(["user"], "POST", "/scim/v2/Users", "/scim/v2/Users")
	not authz.allow with input as machine("POST", "/api/v1/users")
}

test_a_service_evaluates_a_policy_but_does_not_change_one if {
	authz.allow with input as machine("POST", "/api/v1/governance/policies/:id/evaluate")
	not authz.allow with input as machine("PUT", "/api/v1/governance/policies/:id")
}

test_separation_of_duties_denies_conflicting_roles if {
	count(authz.deny) > 0 with input as caller(["approver", "requester"], "GET", "/api/v1/reviews", "review")
	count(authz.deny) == 0 with input as caller(["approver"], "GET", "/api/v1/reviews", "review")
}

test_a_duty_conflict_overrides_even_the_admin_bypass if {
	not authz.final_allow with input as caller(["admin", "auditor"], "GET", "/api/v1/users", "user")
	authz.final_allow with input as caller(["admin"], "GET", "/api/v1/users", "user")
}

# Access requests: the route gin matched, as OPAAuthz sends it.
on_route(roles, method, path, route) := {
	"user": {"id": "u-1", "roles": roles, "authenticated": true},
	"method": method,
	"path": path,
	"resource": {"type": "request", "route": route},
}

test_a_plain_user_files_reads_and_cancels_their_own_requests if {
	authz.allow with input as on_route(["user"], "POST", "/api/v1/governance/requests", "/api/v1/governance/requests")
	authz.allow with input as on_route(["user"], "GET", "/api/v1/governance/requests", "/api/v1/governance/requests")
	authz.allow with input as on_route(["user"], "GET", "/api/v1/governance/requests/r-1", "/api/v1/governance/requests/:id")
	authz.allow with input as on_route(["user"], "POST", "/api/v1/governance/requests/r-1/cancel", "/api/v1/governance/requests/:id/cancel")
}

test_a_sponsor_or_manager_reaches_the_approval_routes if {
	authz.allow with input as on_route(["user"], "GET", "/api/v1/governance/my-approvals", "/api/v1/governance/my-approvals")
	authz.allow with input as on_route(["user"], "POST", "/api/v1/governance/requests/r-1/approve", "/api/v1/governance/requests/:id/approve")
	authz.allow with input as on_route(["user"], "POST", "/api/v1/governance/requests/r-1/deny", "/api/v1/governance/requests/:id/deny")
}

test_the_access_request_rule_needs_an_authenticated_caller if {
	not authz.allow with input as {
		"user": {"id": "", "roles": [], "authenticated": false},
		"method": "POST",
		"path": "/api/v1/governance/requests",
		"resource": {"type": "request", "route": "/api/v1/governance/requests"},
	}
}

test_the_access_request_rule_names_its_routes_and_methods_only if {
	not authz.allow with input as on_route(["user"], "POST", "/api/v1/governance/policies", "/api/v1/governance/policies")
	not authz.allow with input as on_route(["user"], "DELETE", "/api/v1/governance/requests/r-1", "/api/v1/governance/requests/:id")
	not authz.allow with input as on_route(["user"], "POST", "/api/v1/governance/reviews", "/api/v1/governance/reviews")
}

test_the_access_request_rule_reads_the_route_not_the_path if {
	not authz.allow with input as on_route(["user"], "POST", "/api/v1/governance/requests", "/api/v1/governance/policies")
}

# Access reviews: the reviewer each one names reaches it, auditor or not;
# governance-service pins the reads and the decisions to that reviewer.
test_a_reviewer_who_is_not_an_auditor_reaches_their_review if {
	authz.allow with input as on_route(["user"], "GET", "/api/v1/governance/reviews", "/api/v1/governance/reviews")
	authz.allow with input as on_route(["user"], "GET", "/api/v1/governance/reviews/v-1", "/api/v1/governance/reviews/:id")
	authz.allow with input as on_route(["user"], "GET", "/api/v1/governance/reviews/v-1/items", "/api/v1/governance/reviews/:id/items")
	authz.allow with input as on_route(["user"], "POST", "/api/v1/governance/reviews/v-1/items/i-1/decision", "/api/v1/governance/reviews/:id/items/:itemId/decision")
	authz.allow with input as on_route(["user"], "POST", "/api/v1/governance/reviews/v-1/items/batch-decision", "/api/v1/governance/reviews/:id/items/batch-decision")
}

# Attestation campaigns: admin-api keeps a reviewer to their own items.
test_an_attestation_reviewer_reaches_their_items if {
	authz.allow with input as on_route(["user"], "GET", "/api/v1/attestation-campaigns", "/api/v1/attestation-campaigns")
	authz.allow with input as on_route(["user"], "GET", "/api/v1/attestation-campaigns/c-1/items", "/api/v1/attestation-campaigns/:id/items")
	authz.allow with input as on_route(["user"], "GET", "/api/v1/attestation-campaigns/c-1/progress", "/api/v1/attestation-campaigns/:id/progress")
	authz.allow with input as on_route(["user"], "POST", "/api/v1/attestation-campaigns/c-1/items/i-1/decide", "/api/v1/attestation-campaigns/:id/items/:itemId/decide")
}

test_running_an_attestation_campaign_stays_with_administrators if {
	not authz.allow with input as on_route(["user"], "POST", "/api/v1/attestation-campaigns", "/api/v1/attestation-campaigns")
	not authz.allow with input as on_route(["user"], "POST", "/api/v1/attestation-campaigns/c-1/launch", "/api/v1/attestation-campaigns/:id/launch")
	not authz.allow with input as on_route(["user"], "POST", "/api/v1/attestation-campaigns/c-1/items/i-1/delegate", "/api/v1/attestation-campaigns/:id/items/:itemId/delegate")
}

test_creating_editing_and_moving_a_review_stay_with_the_role_table if {
	not authz.allow with input as on_route(["user"], "POST", "/api/v1/governance/reviews", "/api/v1/governance/reviews")
	not authz.allow with input as on_route(["user"], "PUT", "/api/v1/governance/reviews/v-1", "/api/v1/governance/reviews/:id")
	not authz.allow with input as on_route(["user"], "PATCH", "/api/v1/governance/reviews/v-1/status", "/api/v1/governance/reviews/:id/status")
}

test_the_reviewer_rule_needs_an_authenticated_caller if {
	not authz.allow with input as {
		"user": {"id": "", "roles": [], "authenticated": false},
		"method": "GET",
		"path": "/api/v1/governance/reviews/v-1",
		"resource": {"type": "review", "route": "/api/v1/governance/reviews/:id"},
	}
}

test_the_reviewer_rule_reads_the_route_not_the_path if {
	not authz.allow with input as on_route(["user"], "POST", "/api/v1/governance/reviews/v-1/items/i-1/decision", "/api/v1/governance/policies")
}

# A delegation, as OPAAuthz sends it: the caller's in the request's own
# organization, or nothing.
delegate(permissions, method, route) := {
	"user": {"id": "u-1", "roles": ["user"], "authenticated": true, "delegated_permissions": permissions},
	"method": method,
	"path": route,
	"resource": {"type": "mode", "route": route},
}

test_a_delegated_permission_opens_the_routes_that_ask_for_it if {
	authz.allow with input as delegate(["selfheal:manage"], "PUT", "/api/v1/selfheal/mode")
	authz.allow with input as delegate(["users:read", "selfheal:manage"], "POST", "/api/v1/selfheal/sweep")
}

test_another_permission_or_none_opens_nothing if {
	not authz.allow with input as delegate(["selfheal:read"], "PUT", "/api/v1/selfheal/mode")
	not authz.allow with input as delegate([], "PUT", "/api/v1/selfheal/mode")
	not authz.allow with input as on_route(["user"], "PUT", "/api/v1/selfheal/mode", "/api/v1/selfheal/mode")
}

test_a_delegated_permission_opens_no_other_route_or_method if {
	not authz.allow with input as delegate(["selfheal:manage"], "GET", "/api/v1/selfheal/mode")
	not authz.allow with input as delegate(["selfheal:manage"], "GET", "/api/v1/selfheal/status")
	not authz.allow with input as delegate(["policies:write", "policy:write"], "POST", "/api/v1/governance/policies")
	not authz.allow with input as delegate(["applications:write"], "POST", "/api/v1/applications")
}

test_a_delegation_needs_an_authenticated_caller if {
	not authz.allow with input as {
		"user": {"id": "", "roles": [], "authenticated": false, "delegated_permissions": ["selfheal:manage"]},
		"method": "PUT",
		"path": "/api/v1/selfheal/mode",
		"resource": {"type": "mode", "route": "/api/v1/selfheal/mode"},
	}
}

test_a_duty_conflict_overrides_a_delegation if {
	not authz.final_allow with input as {
		"user": {"id": "u-1", "roles": ["approver", "requester"], "authenticated": true, "delegated_permissions": ["selfheal:manage"]},
		"method": "PUT",
		"path": "/api/v1/selfheal/mode",
		"resource": {"type": "mode", "route": "/api/v1/selfheal/mode"},
	}
}

# The services decode deny as a list. count() works on an object too, so the
# tests above would pass with one.
test_deny_is_a_set_the_services_can_read if {
	is_set(authz.deny) with input as caller(["admin"], "GET", "/api/v1/users", "user")
	is_set(authz.deny) with input as caller(["approver", "requester"], "GET", "/api/v1/reviews", "review")
}
