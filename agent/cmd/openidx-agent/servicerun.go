package main

import (
	"os"
	"strings"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"

	"github.com/openidx/openidx/agent/internal/winservice"
)

// serviceRunArgs reports whether args (os.Args[1:]) are the SCM's
// `service run [--config-dir DIR]` command line, and the config dir it names.
// main uses it to hand the process to the service dispatcher before cobra,
// flag defaults or anything that reads agent.json, the registry or the network.
func serviceRunArgs(args []string) (dir string, ok bool) {
	if len(args) < 2 || args[0] != "service" || args[1] != "run" {
		return "", false
	}
	dir = defaultConfigDir()
	rest := args[2:]
	for i := 0; i < len(rest); i++ {
		a := rest[i]
		switch {
		case a == "--config-dir" && i+1 < len(rest):
			dir = rest[i+1]
			i++
		case strings.HasPrefix(a, "--config-dir="):
			dir = strings.TrimPrefix(a, "--config-dir=")
		}
	}
	return dir, true
}

// serviceLogEnv names a file the service appends its log to. A Windows
// service has no console, so without it the log goes nowhere. An administrator
// sets it in the service's own environment (the Environment value of
// HKLM\SYSTEM\CurrentControlSet\Services\OpenIDXAgent) and restarts the
// service. Unset, nothing changes. The file is not rotated.
const serviceLogEnv = "OPENIDX_AGENT_LOG_FILE"

// alsoLogTo returns l writing to path too, at the same level. A path that
// cannot be opened leaves l as it was: a log is no reason not to run.
func alsoLogTo(l *zap.Logger, path string, level zap.AtomicLevel) *zap.Logger {
	if path == "" {
		return l
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600) //nolint:gosec // administrator-named file
	if err != nil {
		l.Warn("service: cannot open the log file", zap.String("path", path), zap.Error(err))
		return l
	}
	file := zapcore.NewCore(zapcore.NewJSONEncoder(zap.NewProductionEncoderConfig()), zapcore.Lock(f), level)
	return l.WithOptions(zap.WrapCore(func(c zapcore.Core) zapcore.Core { return zapcore.NewTee(c, file) }))
}

// runServiceFast connects to the SCM first. All config, enrolment and network
// work happens in the service handler after it has reported Running.
func runServiceFast(dir string) error {
	pc := zap.NewProductionConfig()
	logLevel = pc.Level // applyConfigLogLevel adjusts it once Running
	l, err := pc.Build()
	if err != nil {
		l = zap.NewNop()
	}
	l = alsoLogTo(l, os.Getenv(serviceLogEnv), logLevel)
	logger = l
	configDir = dir
	defer func() { _ = l.Sync() }()
	return winservice.Run(l, dir, Version, applyConfigLogLevel)
}
