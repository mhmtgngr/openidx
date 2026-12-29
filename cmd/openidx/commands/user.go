package commands

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/signal"
	"text/tabwriter"

	"github.com/openidx/openidx/cmd/openidx/userclient"
	"github.com/spf13/cobra"
)

// The commands for the person who uses OpenIDX, as opposed to the developer
// who runs it.

// userCommand is a command that runs against the stored sign-in.
func userCommand(use, short string, args cobra.PositionalArgs, run func(*cobra.Command, *userclient.Client, []string) error) *cobra.Command {
	return &cobra.Command{
		Use:   use,
		Short: short,
		Args:  args,
		RunE: func(cmd *cobra.Command, argv []string) error {
			cmd.SilenceUsage = true // a refusal is not a usage mistake
			store, err := userclient.DefaultStore()
			if err != nil {
				return err
			}
			return run(cmd, userclient.New(store, cmd.ErrOrStderr()), argv)
		},
	}
}

func jsonFlag(cmd *cobra.Command) *cobra.Command {
	cmd.Flags().Bool("json", false, "Print JSON")
	return cmd
}

// printResult writes v as JSON when --json is set, and calls text otherwise.
func printResult(cmd *cobra.Command, v any, text func(w io.Writer)) error {
	if asJSON, _ := cmd.Flags().GetBool("json"); asJSON {
		enc := json.NewEncoder(cmd.OutOrStdout())
		enc.SetIndent("", "  ")
		return enc.Encode(v)
	}
	w := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
	text(w)
	return w.Flush()
}

func line(w io.Writer, fields ...string) {
	for i, f := range fields {
		if i > 0 {
			_, _ = io.WriteString(w, "\t")
		}
		_, _ = io.WriteString(w, userclient.Printable(f))
	}
	_, _ = io.WriteString(w, "\n")
}

// NewLoginCommand signs in through the browser.
func NewLoginCommand() *cobra.Command {
	var opts userclient.LoginOptions
	cmd := userCommand("login --server <url>", "Sign in to an OpenIDX server through the browser", cobra.NoArgs,
		func(cmd *cobra.Command, c *userclient.Client, _ []string) error {
			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt)
			defer stop()
			if err := c.Login(ctx, opts); err != nil {
				return err
			}
			id, err := c.WhoAmI(ctx)
			if err != nil {
				return err
			}
			return printResult(cmd, id, func(w io.Writer) { line(w, "Signed in to "+id.Server+" as "+id.Username) })
		})
	cmd.Flags().StringVar(&opts.Server, "server", "", "The server's address (its issuer), for example https://openidx.example.com")
	cmd.Flags().StringVar(&opts.ClientID, "client-id", userclient.ClientID, "OAuth client registered for this command")
	cmd.Flags().BoolVar(&opts.Fresh, "fresh", false, "Authenticate again, second factor included")
	cmd.Flags().BoolVar(&opts.NoBrowser, "no-browser", false, "Only print the sign-in address")
	_ = cmd.MarkFlagRequired("server")
	return jsonFlag(cmd)
}

// NewLogoutCommand revokes and removes the tokens.
func NewLogoutCommand() *cobra.Command {
	return jsonFlag(userCommand("logout", "Revoke and remove the stored tokens", cobra.NoArgs,
		func(cmd *cobra.Command, c *userclient.Client, _ []string) error {
			if err := c.Logout(cmd.Context()); err != nil {
				return err
			}
			return printResult(cmd, map[string]bool{"signed_out": true}, func(w io.Writer) { line(w, "Signed out.") })
		}))
}

// NewWhoamiCommand says who is signed in.
func NewWhoamiCommand() *cobra.Command {
	return jsonFlag(userCommand("whoami", "Show who is signed in", cobra.NoArgs,
		func(cmd *cobra.Command, c *userclient.Client, _ []string) error {
			id, err := c.WhoAmI(cmd.Context())
			if err != nil {
				return err
			}
			return printResult(cmd, id, func(w io.Writer) {
				line(w, "Server", id.Server)
				line(w, "User", id.Username)
				line(w, "Name", id.Name)
				line(w, "Email", id.Email)
				line(w, "Id", id.Subject)
			})
		}))
}

// NewAppsCommand lists the person's applications.
func NewAppsCommand() *cobra.Command {
	return jsonFlag(userCommand("apps", "List your applications", cobra.NoArgs,
		func(cmd *cobra.Command, c *userclient.Client, _ []string) error {
			apps, err := c.Applications(cmd.Context())
			if err != nil {
				return err
			}
			if apps == nil {
				apps = []userclient.Application{}
			}
			return printResult(cmd, apps, func(w io.Writer) {
				if len(apps) == 0 {
					line(w, "You have no applications.")
					return
				}
				line(w, "NAME", "ADDRESS", "DESCRIPTION")
				for _, a := range apps {
					line(w, a.Name, a.URL, a.Description)
				}
			})
		}))
}

// NewRequestsCommand lists and files access requests.
func NewRequestsCommand() *cobra.Command {
	cmd := jsonFlag(userCommand("requests", "List your access requests", cobra.NoArgs,
		func(cmd *cobra.Command, c *userclient.Client, _ []string) error {
			requests, err := c.Requests(cmd.Context())
			if err != nil {
				return err
			}
			if requests == nil {
				requests = []userclient.AccessRequest{}
			}
			return printResult(cmd, requests, func(w io.Writer) {
				if len(requests) == 0 {
					line(w, "You have no access requests.")
					return
				}
				line(w, "ID", "STATUS", "TYPE", "RESOURCE", "CREATED")
				for _, r := range requests {
					line(w, r.ID, r.Status, r.ResourceType, r.ResourceName, r.CreatedAt.Format("2006-01-02 15:04"))
				}
			})
		}))

	var in userclient.NewAccessRequest
	create := userCommand("create --type <type>", "Ask for access", cobra.NoArgs,
		func(cmd *cobra.Command, c *userclient.Client, _ []string) error {
			r, err := c.CreateRequest(cmd.Context(), in)
			if err != nil {
				return err
			}
			return printResult(cmd, r, func(w io.Writer) {
				line(w, fmt.Sprintf("Request %s for %s is %s.", r.ID, r.ResourceName, r.Status))
			})
		})
	create.Flags().StringVar(&in.ResourceType, "type", "", "Resource type, such as role, group, application or pam_entry")
	create.Flags().StringVar(&in.ResourceID, "id", "", "Resource id")
	create.Flags().StringVar(&in.ResourceName, "name", "", "Resource name (not needed for pam_entry)")
	create.Flags().StringVar(&in.Justification, "reason", "", "Why you need it")
	create.Flags().StringVar(&in.Duration, "duration", "", "How long, such as 4h or 7d (empty: no end)")
	_ = create.MarkFlagRequired("type")
	cmd.AddCommand(jsonFlag(create))
	return cmd
}

// NewSSHCommand connects with a short-lived certificate.
func NewSSHCommand() *cobra.Command {
	var opts userclient.SSHOptions
	cmd := userCommand("ssh <entry or host> [-- command...]", "Connect over SSH with a short-lived certificate", cobra.MinimumNArgs(1),
		func(cmd *cobra.Command, c *userclient.Client, args []string) error {
			opts.Target, opts.Command = args[0], args[1:]
			opts.Stdin, opts.Stdout, opts.Stderr = cmd.InOrStdin(), cmd.OutOrStdout(), cmd.ErrOrStderr()
			err := c.SSH(cmd.Context(), opts)
			if _, ssh := err.(*userclient.ExitError); ssh {
				cmd.SilenceErrors = true // ssh has said what went wrong
			}
			return err
		})
	cmd.Flags().StringVarP(&opts.Login, "login", "l", "", "Login on the host (default: the entry's)")
	cmd.Flags().IntVarP(&opts.Port, "port", "p", 0, "Port (default: the entry's)")
	cmd.Flags().StringVar(&opts.Reason, "reason", "", "Reason recorded with the certificate")
	cmd.Flags().IntVar(&opts.TTLMinutes, "ttl", 5, "Certificate lifetime in minutes")
	return cmd
}
