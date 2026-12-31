package identity

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/orgctx"
	"github.com/openidx/openidx/internal/jitgrant"
)

// lastAdminFixture is an organization of its own with the admin role.
type lastAdminFixture struct {
	t      *testing.T
	svc    *Service
	ctx    context.Context
	org    string
	role   string
	suffix string
	n      int
}

func newLastAdminFixture(t *testing.T) (*lastAdminFixture, func()) {
	t.Helper()
	db, cleanup := setupMigratedDB(t)
	if db == nil {
		return nil, func() {}
	}
	gin.SetMode(gin.TestMode)
	f := &lastAdminFixture{t: t, suffix: fmt.Sprintf("%d", time.Now().UnixNano())}
	f.svc = &Service{db: db, logger: zap.NewNop(), users: NewPostgresUserRepository(db)}
	f.ctx = context.Background()
	f.org = f.scalar(`INSERT INTO organizations (name, slug) VALUES ($1, $1) RETURNING id::text`, "la-"+f.suffix)
	f.ctx = orgctx.With(f.ctx, orgctx.Org{ID: f.org})
	f.role = f.scalar(`INSERT INTO roles (org_id, name) VALUES ($1, 'admin')
		ON CONFLICT (org_id, name) DO UPDATE SET name = excluded.name RETURNING id::text`, f.org)
	return f, cleanup
}

func (f *lastAdminFixture) scalar(q string, args ...any) (v string) {
	f.t.Helper()
	if err := f.svc.db.Pool.QueryRow(f.ctx, q, args...).Scan(&v); err != nil {
		f.t.Fatalf("(%s): %v", q, err)
	}
	return v
}

func (f *lastAdminFixture) admin() string {
	f.t.Helper()
	f.n++
	id := f.scalar(`INSERT INTO users (org_id, username, email, enabled) VALUES ($1, $2::text, $2::text || '@example.test', true) RETURNING id::text`,
		f.org, fmt.Sprintf("la-%d-%s", f.n, f.suffix))
	f.scalar(`INSERT INTO user_roles (user_id, role_id, org_id) VALUES ($1, $2, $3) RETURNING user_id::text`, id, f.role, f.org)
	return id
}

func (f *lastAdminFixture) administrators() string {
	f.t.Helper()
	return f.scalar(`SELECT count(*)::text FROM (`+jitgrant.AdministratorsSQL+`) a`, f.org)
}

// serve answers one request to handler as an administrator of the organization.
func (f *lastAdminFixture) serve(handler gin.HandlerFunc, params gin.Params, body string) *httptest.ResponseRecorder {
	f.t.Helper()
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body)).WithContext(f.ctx)
	c.Request.Header.Set("Content-Type", "application/json")
	c.Params = params
	handler(c)
	return w
}

// Every administrative change that would take the organization's last
// administrator is refused with 409 and changes nothing; the same change on one
// of two administrators goes through.
func TestTheLastAdministratorIsKept(t *testing.T) {
	name := func(f *lastAdminFixture, id string) string {
		return f.scalar(`SELECT username FROM users WHERE id = $1`, id)
	}
	changes := map[string]func(f *lastAdminFixture, id string) int{
		"remove the role": func(f *lastAdminFixture, id string) int {
			return f.serve(f.svc.handleRemoveUserRole, gin.Params{{Key: "id", Value: id}, {Key: "roleId", Value: f.role}}, "").Code
		},
		"replace the role set": func(f *lastAdminFixture, id string) int {
			return f.serve(f.svc.handleUpdateUserRoles, gin.Params{{Key: "id", Value: id}}, `{"role_ids":[]}`).Code
		},
		"disable the account": func(f *lastAdminFixture, id string) int {
			n := name(f, id)
			return f.serve(f.svc.handleUpdateUser, gin.Params{{Key: "id", Value: id}},
				fmt.Sprintf(`{"userName":%q,"emails":[{"value":"%s@example.test"}],"enabled":false}`, n, n)).Code
		},
		"delete the account": func(f *lastAdminFixture, id string) int {
			return f.serve(f.svc.handleDeleteUser, gin.Params{{Key: "id", Value: id}}, "").Code
		},
		"offboard": func(f *lastAdminFixture, id string) int {
			return f.serve(f.svc.handleOffboardUser, gin.Params{{Key: "id", Value: id}}, "").Code
		},
		"lifecycle disable": func(f *lastAdminFixture, id string) int {
			return statusOf(f.svc.executeLifecycleAction(f.ctx, id, map[string]interface{}{"type": "disable_user"}))
		},
		"lifecycle remove role": func(f *lastAdminFixture, id string) int {
			return statusOf(f.svc.executeLifecycleAction(f.ctx, id, map[string]interface{}{"type": "remove_role", "role_id": f.role}))
		},
	}
	for what, change := range changes {
		t.Run(what, func(t *testing.T) {
			f, cleanup := newLastAdminFixture(t)
			if f == nil {
				return
			}
			defer cleanup()
			first, last := f.admin(), f.admin()
			key := f.scalar(`INSERT INTO api_keys (org_id, user_id, name, key_prefix, key_hash, status)
				VALUES ($1, $2, 'k', 'la', $3, 'active') RETURNING id::text`, f.org, last, "la-"+f.suffix)

			if code := change(f, first); code >= 300 {
				t.Fatalf("one of two administrators: %d", code)
			}
			if got := f.administrators(); got != "1" {
				t.Fatalf("%s administrators after the first change, want 1", got)
			}
			if code := change(f, last); code != http.StatusConflict {
				t.Errorf("the last administrator: %d, want 409", code)
			}
			if got := f.administrators(); got != "1" {
				t.Errorf("%s administrators after the refusal, want 1", got)
			}
			if got := f.scalar(`SELECT status FROM api_keys WHERE id = $1`, key); got != "active" {
				t.Errorf("a refused change left the administrator's API key %q", got)
			}
		})
	}
}

func statusOf(err error) int {
	switch {
	case err == nil:
		return http.StatusOK
	case errors.Is(err, jitgrant.ErrLastAdministrator):
		return http.StatusConflict
	}
	return http.StatusInternalServerError
}

// Deleting or renaming the administrator role takes it from everybody who holds
// it, so it is refused while no other role makes someone an administrator.
func TestTheAdministratorRoleIsKeptWhileItIsTheOnlyOne(t *testing.T) {
	f, cleanup := newLastAdminFixture(t)
	if f == nil {
		return
	}
	defer cleanup()
	f.admin()
	id := gin.Params{{Key: "id", Value: f.role}}
	if code := f.serve(f.svc.handleUpdateRole, id, `{"name":"renamed"}`).Code; code != http.StatusConflict {
		t.Errorf("rename: %d, want 409", code)
	}
	if code := f.serve(f.svc.handleUpdateRole, id, `{"name":"admin","description":"edited"}`).Code; code != http.StatusOK {
		t.Errorf("an edit that keeps the name: %d, want 200", code)
	}
	if code := f.serve(f.svc.handleDeleteRole, id, "").Code; code != http.StatusConflict {
		t.Errorf("delete: %d, want 409", code)
	}
	if got := f.administrators(); got != "1" {
		t.Errorf("%s administrators left, want 1", got)
	}
}

// Two administrators removed at the same moment: one of the two stays.
func TestTwoAdministratorsRemovedAtOnceLeaveOne(t *testing.T) {
	f, cleanup := newLastAdminFixture(t)
	if f == nil {
		return
	}
	defer cleanup()
	for round := 0; round < 10; round++ {
		ids := []string{f.admin(), f.admin()}
		errs := make([]error, 2)
		var wg sync.WaitGroup
		for i := range ids {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if i == 0 {
					errs[i] = f.svc.RemoveUserRole(f.ctx, ids[i], f.role)
				} else {
					errs[i] = f.svc.executeLifecycleAction(f.ctx, ids[i], map[string]interface{}{"type": "disable_user"})
				}
			}()
		}
		wg.Wait()
		if (statusOf(errs[0]) == http.StatusOK) == (statusOf(errs[1]) == http.StatusOK) {
			t.Fatalf("round %d: %v and %v, want exactly one refused", round, errs[0], errs[1])
		}
		if got := f.administrators(); got != "1" {
			t.Fatalf("round %d: %s administrators left, want 1", round, got)
		}
		f.scalar(`WITH gone AS (DELETE FROM user_roles WHERE org_id = $1 RETURNING 1) SELECT count(*)::text FROM gone`, f.org)
	}
}
