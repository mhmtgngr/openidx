# Tenant isolation in the database, not only in the queries

> **Draft. Not published.** For use after M1
> ([launch plan](../launch-plan.md)). Check every claim again before posting.

An application that serves several organizations usually keeps them apart with
a `WHERE org_id = ...` in each query. One forgotten line, and one organization
reads another's rows.

OpenIDX also asks PostgreSQL to keep them apart. Tenant tables carry an
`org_id` and a row-level security policy, with `FORCE ROW LEVEL SECURITY` so
that the policy applies to the table's owner too. The exceptions are a short
list in the code, each with its reason
([`scoped.go`](../../../tools/orgscope/scoped.go)). The organization of each
request is set on the database connection when it is taken from the pool. On a
protected table, a request with no organization sees no rows.

Two checks in CI hold this. A linter fails the build on a query of a tenant
table that does not name its organization, unless the line says why. Tests run
against PostgreSQL as a role that cannot bypass row-level security.

The limits matter as much. Some background work has to cross organizations and
uses a bypass, and how that is held differs between install types. Read
[the tenancy boundary](../../SECURITY-TENANCY.md) and the
[maturity matrix](../../../README.md#feature-maturity) before you rely on it.
Multi-tenancy is Beta, and nobody outside the project has tested it.

If you find a hole, please report it privately
([security policy](../../../SECURITY.md)).
