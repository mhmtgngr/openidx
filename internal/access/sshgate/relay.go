package sshgate

import (
	"context"
	"io"
	"strings"
	"sync"

	"go.uber.org/zap"
	"golang.org/x/crypto/ssh"
)

type ptyRequest struct {
	Term                          string
	Cols, Rows, WidthPx, HeightPx uint32
	Modes                         string
}

type windowChange struct{ Cols, Rows, WidthPx, HeightPx uint32 }

type commandRequest struct{ Command string }

// hasAlternateScreen reports whether programs on a terminal of this type take
// an alternate screen, which is how the guard knows a full-screen one. guacd's
// default, "linux", does not: what is typed in an editor would be judged, and a
// refusal would send the keys that clear a shell's line into it.
func hasAlternateScreen(term string) bool {
	for _, p := range []string{"xterm", "screen", "tmux", "rxvt"} {
		if strings.HasPrefix(term, p) {
			return true
		}
	}
	return false
}

// relayChannel serves one session channel: it passes on the requests a
// terminal needs, refuses agent and X11 forwarding, environment variables and
// every subsystem but sftp, and puts the guard on what is typed.
func relayChannel(ctx context.Context, nc ssh.NewChannel, up *Upstream, log *zap.Logger) {
	target, targetReqs, err := up.Client.OpenChannel("session", nil)
	if err != nil {
		_ = nc.Reject(ssh.ConnectionFailed, "the target refused a session")
		return
	}
	defer target.Close()
	ch, reqs, err := nc.Accept()
	if err != nil {
		return
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	var (
		guard      = NewGuard(up.Control, target, func(msg string) { _, _ = io.WriteString(ch, msg) })
		hasPTY     bool
		started    bool
		output     sync.WaitGroup
		pumping    = make(chan struct{})
		statusSent = make(chan struct{})
		outputOnce sync.Once
	)
	// The target's exit status goes back, after its output. A quick command's
	// can arrive before the output is being copied.
	go func() {
		defer close(statusSent)
		for r := range targetReqs {
			if r.Type == "exit-status" || r.Type == "exit-signal" {
				select {
				case <-pumping:
					output.Wait()
				case <-ctx.Done():
				}
				_, _ = ch.SendRequest(r.Type, false, r.Payload)
				outputOnce.Do(func() { _ = ch.CloseWrite() })
			}
			if r.WantReply {
				_ = r.Reply(false, nil)
			}
		}
	}()

	pumpOutput := func(guarded bool) {
		copyOut := func(dst io.Writer, src io.Reader) {
			defer output.Done()
			buf := make([]byte, 32<<10)
			for {
				n, err := src.Read(buf)
				if n > 0 {
					p := buf[:n]
					if guarded {
						p = guard.Output(p)
					}
					if _, werr := dst.Write(p); werr != nil {
						return
					}
				}
				if err != nil {
					return
				}
			}
		}
		output.Add(2)
		close(pumping)
		go copyOut(ch, target)
		go copyOut(ch.Stderr(), target.Stderr())
		// The target's channel closing ends ours.
		go func() {
			output.Wait()
			<-statusSent
			_ = ch.Close()
		}()
	}

	pumpInput := func(guarded bool) {
		if !guarded {
			go func() {
				_, _ = io.Copy(target, ch)
				_ = target.CloseWrite()
			}()
			return
		}
		input := make(chan []byte, 64)
		go func() {
			defer close(input)
			buf := make([]byte, 32<<10)
			for {
				n, err := ch.Read(buf)
				if n > 0 {
					select {
					case input <- append([]byte(nil), buf[:n]...):
					case <-ctx.Done():
						return
					}
				}
				if err != nil {
					return
				}
			}
		}()
		go func() {
			if err := guard.Run(ctx, input); err != nil && ctx.Err() == nil {
				log.Info("ssh gate: input relay ended", zap.Error(err))
			}
			_ = target.CloseWrite()
		}()
	}

	forward := func(r *ssh.Request) bool {
		ok, err := target.SendRequest(r.Type, r.WantReply, r.Payload)
		return err == nil && (ok || !r.WantReply)
	}
	reply := func(r *ssh.Request, ok bool) {
		if r.WantReply {
			_ = r.Reply(ok, nil)
		}
	}

	for r := range reqs {
		switch r.Type {
		case "pty-req":
			var p ptyRequest
			if started || ssh.Unmarshal(r.Payload, &p) != nil {
				reply(r, false)
				continue
			}
			guard.Resize(int(p.Cols), int(p.Rows))
			if !hasAlternateScreen(p.Term) {
				p.Term = "xterm"
				r.Payload = ssh.Marshal(p)
			}
			ok := forward(r)
			hasPTY = hasPTY || ok
			reply(r, ok)
		case "window-change":
			var w windowChange
			if ssh.Unmarshal(r.Payload, &w) == nil {
				guard.Resize(int(w.Cols), int(w.Rows))
				forward(r)
			}
		case "shell":
			// A shell without a terminal would read commands from a stream the
			// guard cannot follow.
			if started || !hasPTY || !forward(r) {
				reply(r, false)
				continue
			}
			started = true
			pumpOutput(true)
			pumpInput(true)
			reply(r, true)
		case "exec":
			var c commandRequest
			if started || ssh.Unmarshal(r.Payload, &c) != nil {
				reply(r, false)
				continue
			}
			started = true
			// The request is accepted either way, so that the refusal and its
			// exit status reach the caller.
			reply(r, true)
			go func(payload []byte, pty bool) {
				if !judgeExec(ctx, up.Control, c.Command, ch) {
					_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{126}))
					_ = ch.Close()
					return
				}
				pumpOutput(pty)
				if ok, err := target.SendRequest("exec", true, payload); err != nil || !ok {
					_ = ch.Close()
					return
				}
				pumpInput(pty)
			}(r.Payload, hasPTY)
		case "subsystem":
			var c commandRequest
			if started || !up.AllowSFTP || ssh.Unmarshal(r.Payload, &c) != nil || c.Command != "sftp" || !forward(r) {
				reply(r, false)
				continue
			}
			started = true
			pumpOutput(false)
			pumpInput(false)
			reply(r, true)
		case "signal":
			forward(r)
		default:
			// auth-agent-req, x11-req, env and anything else.
			reply(r, false)
		}
	}
}

// judgeExec applies the rules to a command sent as an exec request.
func judgeExec(ctx context.Context, control Control, command string, ch ssh.Channel) bool {
	refuse := func(reason string) bool {
		_, _ = io.WriteString(ch.Stderr(), "[openidx] "+reason+"\r\n")
		return false
	}
	policy, err := control.Policy(ctx)
	if err != nil {
		return refuse("the command rules could not be read")
	}
	res := policy.Check(command)
	m := newMatch(res, command)
	switch res.Action {
	case ActionAlert:
		m.Outcome = OutcomeAlerted
		control.Report(m)
	case ActionBlock:
		m.Outcome = OutcomeBlocked
		control.Report(m)
		return refuse("command blocked by the SSH command policy" + ruleSuffix(res.Rule))
	case ActionApproval:
		if !reviewable(command) {
			m.Outcome = OutcomeBlocked
			control.Report(m)
			return refuse("command blocked: an approver could not be shown all of it" + ruleSuffix(res.Rule))
		}
		_, _ = io.WriteString(ch.Stderr(), "[openidx] this command needs approval; waiting.\r\n")
		m.Outcome = OutcomeDenied
		if control.Approve(ctx, m) && ctx.Err() == nil {
			m.Outcome = OutcomeApproved
		}
		control.Report(m)
		if m.Outcome != OutcomeApproved {
			return refuse("command not approved" + ruleSuffix(res.Rule))
		}
	}
	return true
}
