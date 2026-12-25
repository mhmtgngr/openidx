package backup

import (
	"strings"
	"testing"
)

func TestForAnyOwnerLeavesTheOwnerOutAndTheRowsAlone(t *testing.T) {
	const tail = " IN SCHEMA public GRANT SELECT ON TABLES TO openidx_app;\n"
	row := "COPY public.notes (body) FROM stdin;\nSET transaction_timeout = 0;\nALTER DEFAULT PRIVILEGES FOR ROLE openidx" + tail + "\\.\n"
	in := "SET transaction_timeout = 0;\n" + row + "SET transaction_timeout = 0;\n" + "ALTER DEFAULT PRIVILEGES FOR ROLE openidx" + tail +
		`ALTER DEFAULT PRIVILEGES FOR ROLE "my ""own"" er"` + tail + "SELECT 1; -- no newline"
	want := row + strings.Repeat("ALTER DEFAULT PRIVILEGES"+tail, 2) + "SELECT 1; -- no newline"

	var out strings.Builder
	if err := forAnyOwner(&out, strings.NewReader(in)); err != nil {
		t.Fatal(err)
	}
	if out.String() != want {
		t.Errorf("got:\n%s\nwant:\n%s", out.String(), want)
	}
}
