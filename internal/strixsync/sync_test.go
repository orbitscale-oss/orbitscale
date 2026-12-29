package strixsync

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"

	"github.com/orbitscale-oss/orbitscale/internal/strix"
)

func TestEnrichAssetIPsResolvesEachHostOnce(t *testing.T) {
	var calls atomic.Int32
	lookup := func(_ context.Context, host string) ([]string, error) {
		calls.Add(1)
		switch host {
		case "api.example.test":
			return []string{"203.0.113.10"}, nil
		case "app.example.test":
			return []string{"203.0.113.11"}, nil
		default:
			return nil, errors.New("unexpected host")
		}
	}
	assets := []strix.Asset{
		{Type: "endpoint", Domain: "api.example.test", URL: "https://api.example.test/a"},
		{Type: "endpoint", Domain: "api.example.test", URL: "https://api.example.test/b"},
		{Type: "endpoint", Domain: "api.example.test", URL: "https://api.example.test/c"},
		{Type: "endpoint", Domain: "app.example.test", URL: "https://app.example.test/"},
	}
	enrichAssetIPsWithResolver(t.Context(), assets, lookup)
	if calls.Load() != 2 {
		t.Fatalf("lookup calls=%d want 2", calls.Load())
	}
	for _, asset := range assets[:3] {
		if asset.IP != "203.0.113.10" {
			t.Fatalf("api asset ip=%q", asset.IP)
		}
	}
	if assets[3].IP != "203.0.113.11" {
		t.Fatalf("app asset ip=%q", assets[3].IP)
	}
}
