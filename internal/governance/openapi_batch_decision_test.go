package governance

import (
	"os"
	"sort"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// The batch decision body the API description gives is the one the handler
// reads: a body built from it decides the items it names.
func TestTheDocumentedBatchDecisionBodyIsTheOneTheHandlerReads(t *testing.T) {
	raw, err := os.ReadFile("../../api/openapi/governance-service.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var spec struct {
		Paths map[string]struct {
			Post struct {
				RequestBody struct {
					Content map[string]struct {
						Schema struct {
							Required   []string       `yaml:"required"`
							Properties map[string]any `yaml:"properties"`
						} `yaml:"schema"`
					} `yaml:"content"`
				} `yaml:"requestBody"`
			} `yaml:"post"`
		} `yaml:"paths"`
	}
	if err := yaml.Unmarshal(raw, &spec); err != nil {
		t.Fatal(err)
	}
	schema := spec.Paths["/api/v1/governance/reviews/{id}/items/batch-decision"].Post.RequestBody.Content["application/json"].Schema
	var documented []string
	for name := range schema.Properties {
		documented = append(documented, name)
	}
	sort.Strings(documented)
	if got := strings.Join(documented, ","); got != "comments,decision,item_ids" {
		t.Errorf("documented properties = %q, want comments,decision,item_ids", got)
	}
	required := append([]string(nil), schema.Required...)
	sort.Strings(required)
	if got := strings.Join(required, ","); got != "decision,item_ids" {
		t.Errorf("documented required = %q, want decision,item_ids", got)
	}

	f, cleanup := newCampaignFixture(t, -1)
	if f == nil {
		return
	}
	defer cleanup()
	run := f.run(ScheduledCampaign{ReviewerStrategy: "specific_user", ReviewerID: &f.admin})
	item := f.scalar(`SELECT id::text FROM review_items WHERE review_id = $1 LIMIT 1`, *run.ReviewID)
	if code, out := f.call(f.admin, "POST", "/reviews/"+*run.ReviewID+"/items/batch-decision",
		`{"item_ids":["`+item+`"],"decision":"approved","comments":"ok"}`, "admin"); code != 200 {
		t.Fatalf("batch decision: %d %s", code, out)
	}
	if got := f.scalar(`SELECT decision || ' ' || comments FROM review_items WHERE id = $1`, item); got != "approved ok" {
		t.Errorf("the item = %q, want approved ok", got)
	}
}
