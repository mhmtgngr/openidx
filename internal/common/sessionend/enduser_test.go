package sessionend

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

type scriptedExec struct {
	failOn string
	ran    []string
}

func (e *scriptedExec) Exec(_ context.Context, sql string, _ ...any) (pgconn.CommandTag, error) {
	e.ran = append(e.ran, sql)
	if e.failOn != "" && strings.Contains(sql, e.failOn) {
		return pgconn.CommandTag{}, errors.New("refused")
	}
	return pgconn.CommandTag{}, nil
}

// Whatever fails, the statement that ends the sessions still runs, and the
// failure is reported.
func TestEndUserEndsTheSessionsWhateverElseFails(t *testing.T) {
	for _, failOn := range []string{"", "backchannel_logout_pending", "UPDATE oauth_refresh_tokens", "UPDATE sessions"} {
		e := &scriptedExec{failOn: failOn}
		err := EndUser(context.Background(), e, "org", "user")
		if (err != nil) != (failOn != "") {
			t.Errorf("failing %q: error %v", failOn, err)
		}
		if len(e.ran) != 3 || !strings.Contains(e.ran[2], "UPDATE sessions") {
			t.Errorf("failing %q: ran %d statements, the sessions were not ended", failOn, len(e.ran))
		}
	}
	e := &scriptedExec{}
	if err := EndUser(context.Background(), e, "", "user"); !errors.Is(err, ErrNoTenant) || len(e.ran) != 0 {
		t.Errorf("no organization: %v after %d statements", err, len(e.ran))
	}
}
