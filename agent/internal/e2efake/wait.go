package e2efake

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/openidx/openidx/agent/internal/devicestate"
	"github.com/openidx/openidx/agent/internal/ipc"
	"github.com/openidx/openidx/agent/internal/tray"
)

// A Check reports nil once what the journey waits for is so, and otherwise
// what it saw instead.
type Check func(context.Context) error

// Wait runs check every interval until it passes or timeout ends.
func Wait(ctx context.Context, timeout, interval time.Duration, check Check) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	for {
		err := check(ctx)
		if err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("after %s: %w", timeout, err)
		case <-time.After(interval):
		}
	}
}

// ServerState reads the state from the admin interface at adminURL.
func ServerState(ctx context.Context, method, url string) (State, error) {
	var st State
	req, err := http.NewRequestWithContext(ctx, method, url, nil)
	if err != nil {
		return st, err
	}
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		return st, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return st, fmt.Errorf("the fake server answered %d", resp.StatusCode)
	}
	return st, json.NewDecoder(resp.Body).Decode(&st)
}

// ServerSaw waits on the server: "up", "enrolled" (one enrolment), "reported"
// (a configuration and a report, both signed) or "refused-revoked" (the revoke
// reached the device). Any refusal other than the revoke fails it.
func ServerSaw(adminURL, what string) Check {
	return func(ctx context.Context) error {
		st, err := ServerState(ctx, http.MethodGet, strings.TrimRight(adminURL, "/")+"/state")
		if err != nil {
			return err
		}
		if len(st.Refused) > 0 {
			return fmt.Errorf("the server refused requests: %s", strings.Join(st.Refused, "; "))
		}
		ok := false
		switch what {
		case "up":
			ok = true
		case "enrolled":
			ok = st.Enrollments == 1
		case "reported":
			ok = st.Configs > 0 && st.Reports > 0
		case "refused-revoked":
			ok = st.RefusedRevoked > 0
		default:
			return fmt.Errorf("unknown server condition %q", what)
		}
		if !ok {
			return fmt.Errorf("server not %s: %+v", what, st)
		}
		return nil
	}
}

// ServiceShows waits for the service's status interface, the pipe the tray
// reads, to say "enrolled" (and reported) or "revoked".
func ServiceShows(query func() (*ipc.Status, error), want string) Check {
	return func(context.Context) error {
		st, err := query()
		if err != nil {
			return fmt.Errorf("the service did not answer: %w", err)
		}
		ok := false
		switch want {
		case string(devicestate.Enrolled):
			ok = st.Enrolled && !st.Revoked && !st.AuthInvalid && st.LastReportAt != ""
		case string(devicestate.Revoked):
			ok = st.Revoked
		default:
			return fmt.Errorf("unknown service state %q", want)
		}
		if !ok {
			return fmt.Errorf("service status is not %s: %+v", want, *st)
		}
		return nil
	}
}

// TrayState is the device state of the last status line in a tray's log.
func TrayState(log []byte) (string, error) {
	state := ""
	sc := bufio.NewScanner(bytes.NewReader(log))
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		var line map[string]any
		if json.Unmarshal(sc.Bytes(), &line) != nil || line["msg"] != tray.StatusLogMessage {
			continue
		}
		if s, ok := line[tray.StatusLogField].(string); ok {
			state = s
		}
	}
	if err := sc.Err(); err != nil {
		return "", err
	}
	if state == "" {
		return "", errors.New("the tray has logged no status")
	}
	return state, nil
}

// TrayShows waits for the tray's log at path to end in the state want.
func TrayShows(path, want string) Check {
	return func(context.Context) error {
		log, err := os.ReadFile(path) //nolint:gosec // the journey's own file
		if err != nil {
			return err
		}
		got, err := TrayState(log)
		if err != nil {
			return err
		}
		if got != want {
			return fmt.Errorf("the tray shows %q, not %q", got, want)
		}
		return nil
	}
}
