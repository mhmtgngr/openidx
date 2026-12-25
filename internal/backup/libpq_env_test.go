package backup

import (
	"slices"
	"strings"
	"testing"
)

// What the address says reaches pg_dump and psql: the password decoded, and the
// TLS mode, without which they would fall back to an unencrypted connection.
func TestLibpqEnvCarriesTheWholeAddress(t *testing.T) {
	env, err := libpqEnv("postgres://openidx:p%40ss%2Fword@db.example.com:5433/openidx?sslmode=verify-full&sslrootcert=/tls/ca.crt")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"PGHOST=db.example.com", "PGPORT=5433", "PGDATABASE=openidx", "PGUSER=openidx",
		"PGPASSWORD=p@ss/word", "PGSSLMODE=verify-full", "PGSSLROOTCERT=/tls/ca.crt",
	} {
		if !slices.Contains(env, want) {
			t.Errorf("missing %s in %v", want, env)
		}
	}
}

func TestLibpqEnvRefusesWhatItCannotUse(t *testing.T) {
	for _, address := range []string{"", "host=db user=openidx", "postgres://openidx:secret@db:5432/", "postgres://openidx:sec%ret@db/openidx"} {
		_, err := libpqEnv(address)
		if err == nil {
			t.Errorf("%q was accepted", address)
		} else if strings.Contains(err.Error(), "sec") {
			t.Errorf("the error repeats the password: %v", err)
		}
	}
}
