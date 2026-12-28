package artex

import (
	"encoding/json"
	"testing"
)

func TestIDAcceptsNumericAndStringForms(t *testing.T) {
	var got struct {
		Assets   []Asset   `json:"assets"`
		Findings []Finding `json:"findings"`
	}
	raw := []byte(`{
		"assets":[{"id":1204,"type":"endpoint"},{"id":"1205","type":"service"}],
		"findings":[{"id":"143","name":"string id"},{"id":144,"name":"numeric id"}]
	}`)
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Assets) != 2 || got.Assets[0].ID.Int64() != 1204 || got.Assets[1].ID.Int64() != 1205 {
		t.Fatalf("assets: %+v", got.Assets)
	}
	if len(got.Findings) != 2 || got.Findings[0].ID.Int64() != 143 || got.Findings[1].ID.Int64() != 144 {
		t.Fatalf("findings: %+v", got.Findings)
	}
}

func TestIDRejectsGarbage(t *testing.T) {
	var id ID
	if err := json.Unmarshal([]byte(`"not-a-number"`), &id); err == nil {
		t.Fatal("expected error")
	}
}
