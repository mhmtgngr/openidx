// Package connectassist is the map a person finds their way on: every place
// they may already reach, and the matcher that turns their own words into
// places on it. It holds no database and no model; internal/access gathers the
// nodes and this package only reads them.
package connectassist

// Kind is what a destination is, in words a person uses.
type Kind string

// The kinds. They are the My Network kinds plus a plain link.
const (
	KindWeb      Kind = "web"
	KindDesktop  Kind = "remote_desktop"
	KindSSH      Kind = "ssh"
	KindDatabase Kind = "database"
	KindLink     Kind = "link"
)

// Node is one place on a person's map.
type Node struct {
	// ID is stable and says where the node came from: "pam:<uuid>",
	// "app:<uuid>", "route:<id>" or "link:<uuid>".
	ID   string `json:"id"`
	Name string `json:"name"`
	Kind Kind   `json:"kind"`
	// Group is the folder path, outermost first; empty when there is none.
	Group []string `json:"group"`
	// Aliases are the other words people use for it (tags). They are matched
	// and not sent out.
	Aliases []string `json:"-"`
	// Reach is how the person gets there: browser, broker, agent or url.
	Reach string `json:"reach"`
	// Status is ready, request_access or needs_setup.
	Status string `json:"status"`
	// Host is matched so that someone who knows the address can find the
	// place by it. It never leaves the server.
	Host string `json:"-"`
	// URL is where a place that opens in the browser opens ("" for a brokered
	// one). It goes out only on a card the server minted for this person.
	URL string `json:"-"`
}

// Map is everything one person may reach.
type Map struct {
	Nodes []Node
}
