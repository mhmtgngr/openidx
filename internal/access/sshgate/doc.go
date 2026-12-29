// Package sshgate checks SSH commands against an organization's command rules
// before they reach the target (issue #976).
//
// It holds the rules and their matcher (policy.go, normalize.go), a line-level
// terminal emulator (term.go), the guard that holds Enter until the line has
// been judged (guard.go), and the SSH listener guacd is pointed at so that the
// guard sits between it and the target (server.go, relay.go).
//
// It is a guard-rail, not a sandbox: it judges the text of a command line, not
// what the target then does with it. THREAT-MODEL.md lists what it cannot see.
package sshgate
