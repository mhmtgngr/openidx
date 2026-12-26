package access

import "encoding/json"

// detailsJSON renders the details of an audit or feature row. They were built
// with Sprintf, so a quote in a name or a reason made a document the JSONB
// column refuses, and the row was lost, or added a field of its own.
func detailsJSON(details map[string]any) string {
	b, err := json.Marshal(details)
	if err != nil {
		return "{}"
	}
	return string(b)
}
