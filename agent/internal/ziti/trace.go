package ziti

import (
	"fmt"
	"sync/atomic"

	"github.com/openziti/sdk-golang/ziti"

	"github.com/openidx/openidx/agent/internal/doctor"
	"github.com/openidx/openidx/agent/internal/overlaypipe"
)

// traceOverlay is the enrolled identity as `doctor --app` asks it.
type traceOverlay struct {
	ctx ziti.Context
	// routed is set once a router accepted a connection.
	routed *atomic.Bool
}

// OpenTrace loads the enrolled identity for a path trace.
func OpenTrace(identityFile string) (doctor.AppOverlay, error) {
	if identityFile == "" {
		return nil, fmt.Errorf("the agent has no overlay identity")
	}
	if overlaypipe.Needed(identityFile) {
		return nil, doctor.ErrIdentityProtected
	}
	d, err := NewDialer(identityFile)
	if err != nil {
		return nil, err
	}
	o := traceOverlay{ctx: d.ctx, routed: &atomic.Bool{}}
	d.ctx.Events().AddRouterConnectedListener(func(ziti.Context, string, string) { o.routed.Store(true) })
	return o, nil
}

func (o traceOverlay) Authenticate() error { return o.ctx.Authenticate() }

func (o traceOverlay) Service(name string) ([]string, bool, error) {
	if err := o.ctx.RefreshServices(); err != nil {
		return nil, false, err
	}
	svc, found := o.ctx.GetService(name)
	if !found || svc == nil {
		return nil, false, nil
	}
	permissions := make([]string, 0, len(svc.Permissions))
	for _, p := range svc.Permissions {
		permissions = append(permissions, string(p))
	}
	return permissions, true, nil
}

func (o traceOverlay) Terminators(name string) (int, error) {
	list, _, err := o.ctx.GetServiceTerminators(name, 0, 100)
	return len(list), err
}

func (o traceOverlay) Dial(name string) error {
	conn, err := o.ctx.Dial(name)
	if err != nil {
		if !o.routed.Load() {
			return fmt.Errorf("%w: %w", doctor.ErrNoRouter, err)
		}
		return err
	}
	return conn.Close()
}

func (o traceOverlay) Close() { o.ctx.Close() }
