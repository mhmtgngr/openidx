package posturevocab

import "testing"

// edr asks that an endpoint detection product be installed and running. It
// names products from a fixed list, or the exact service names a product the
// list lacks runs as; it needs at least one of the two, or it would pass on
// every device.
func TestEDRCheck(t *testing.T) {
	for _, tc := range []struct {
		name, params, code, field string
	}{
		{"a known product", `{"products":["crowdstrike"]}`, "", ""},
		{"several products", `{"products":["defender_for_endpoint","sentinelone"]}`, "", ""},
		{"a custom service", `{"services":["AcmeEDRAgent"]}`, "", ""},
		{"both", `{"products":["elastic_defend"],"services":["acme-edr"]}`, "", ""},
		{"an unknown product", `{"products":["acme"]}`, CodeInvalidParam, "parameters.products"},
		{"neither", `{}`, CodeMissingParam, "parameters.products"},
		{"empty lists", `{"products":[],"services":[]}`, CodeMissingParam, "parameters.products"},
		{"a service name that reads as an option", `{"services":["-U"]}`, CodeInvalidParam, "parameters.services"},
		{"a service name with a path", `{"services":["../bin/x"]}`, CodeInvalidParam, "parameters.services"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateAgentCheck("EDR", "edr", params(t, tc.params), "critical", []string{"windows"})
			switch {
			case tc.code == "" && err != nil:
				t.Fatalf("refused: %v", err)
			case tc.code != "" && (err == nil || err.Code != tc.code || err.Field != tc.field):
				t.Fatalf("got %+v, want %s on %s", err, tc.code, tc.field)
			}
		})
	}
	if err := ValidateAgentCheck("EDR", "edr", params(t, `{"products":["crowdstrike"]}`), "high", []string{"android"}); err == nil || err.Code != CodePlatformNotSupported {
		t.Errorf("edr on android: %+v", err)
	}
	for _, p := range EDRProducts() {
		if p == "" {
			t.Error("an empty product name")
		}
	}
}
