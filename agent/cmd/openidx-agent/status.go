package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"

	"github.com/spf13/cobra"

	"github.com/openidx/openidx/agent/internal/agent"
	"github.com/openidx/openidx/agent/internal/control"
	"github.com/openidx/openidx/agent/internal/devicestate"
	"github.com/openidx/openidx/agent/internal/doctor"
	"github.com/openidx/openidx/agent/internal/ipc"
)

var statusLang string

var statusCmd = &cobra.Command{
	Use:   "status",
	Short: "Say what this device is allowed to do",
	Long: "Prints the device's state in the words the tray and the app use. It asks the\n" +
		"running service, and where there is none it asks the server.",
	Args:         cobra.NoArgs,
	SilenceUsage: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		return runStatus(cmd.OutOrStdout(), configDir, statusLang, ipc.Query)
	},
}

func init() {
	statusCmd.Flags().StringVar(&statusLang, "lang", "", "output language: en or tr (default: yours)")
	rootCmd.AddCommand(statusCmd)
}

// runStatus prints the device's state and what changes it.
func runStatus(out io.Writer, dir, langFlag string, query func() (*ipc.Status, error)) error {
	lang, err := doctor.ParseLang(langFlag)
	if err != nil {
		return err
	}
	state, err := deviceState(dir, query)
	if err != nil {
		return err
	}
	text := state.In(string(lang))
	label := "Device"
	if lang == doctor.LangTR {
		label = "Cihaz"
	}
	fmt.Fprintf(out, "%s: %s\n", label, text.Word)
	if text.Next != "" {
		fmt.Fprintln(out, text.Next)
	}
	return nil
}

// deviceState is the service's answer (Windows), else the server's.
func deviceState(dir string, query func() (*ipc.Status, error)) (devicestate.State, error) {
	if st, err := query(); err == nil && st != nil {
		return devicestate.FromService(st), nil
	}
	// A configuration this account cannot read is not an unenrolled device.
	if _, err := agent.LoadConfig(dir); err != nil && !errors.Is(err, fs.ErrNotExist) {
		if errors.Is(err, fs.ErrPermission) {
			return "", fmt.Errorf("run this as the account the agent runs as (or an administrator): %w", err)
		}
		return "", err
	}
	engine, err := control.NewEngine(dir, logger)
	if err != nil {
		return "", err
	}
	raw, err := engine.DeviceState()
	if err != nil {
		return "", err
	}
	var payload struct {
		State         string `json:"state"`
		DeviceTrusted bool   `json:"device_trusted"`
	}
	if err := json.Unmarshal([]byte(raw), &payload); err != nil {
		return "", err
	}
	return devicestate.FromServer(payload.State, payload.DeviceTrusted), nil
}
