package tenant

import (
	"testing"
	"time"

	"github.com/orbitscale-oss/orbitscale/internal/config"
)

func TestNormalizeScopeValue(t *testing.T) {
	tests := []struct {
		name    string
		kind    string
		value   string
		want    string
		wantErr bool
	}{
		{name: "domain", kind: ScopeDomain, value: " Example.COM. ", want: "example.com"},
		{name: "cidr masked", kind: ScopeCIDR, value: "10.0.0.9/8", want: "10.0.0.0/8"},
		{name: "asn with prefix", kind: ScopeASN, value: "as13335", want: "13335"},
		{name: "cloud account", kind: ScopeCloudAccount, value: " AWS : 12345 ", want: "aws:12345"},
		{name: "bad kind", kind: "ip", value: "1.1.1.1", wantErr: true},
		{name: "bad asn", kind: ScopeASN, value: "AS0", wantErr: true},
		{name: "bad cloud account", kind: ScopeCloudAccount, value: "aws", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := NormalizeScopeValue(tt.kind, tt.value)
			if (err != nil) != tt.wantErr {
				t.Fatalf("NormalizeScopeValue() error = %v, wantErr %v", err, tt.wantErr)
			}
			if !tt.wantErr && got != tt.want {
				t.Fatalf("got %q want %q", got, tt.want)
			}
		})
	}
}

func TestOptionsFromConfigDefaults(t *testing.T) {
	opts := OptionsFromConfig(config.Config{PublicURL: "https://scan.example/"})
	if opts.PublicURL != "https://scan.example" {
		t.Fatalf("public URL=%q", opts.PublicURL)
	}
	if opts.ProofTTL != 90*24*time.Hour {
		t.Fatalf("proof TTL=%s", opts.ProofTTL)
	}
	empty := OptionsFromConfig(config.Config{})
	if empty.PublicURL != "http://127.0.0.1:8080" {
		t.Fatalf("default public URL=%q", empty.PublicURL)
	}
}

func TestVerificationErrorUsesVerificationMessage(t *testing.T) {
	err := &VerificationError{Verification: &Verification{Error: "challenge missing"}}
	if err.Error() != "challenge missing" {
		t.Fatalf("error=%v", err)
	}
	if (&VerificationError{}).Error() == "" {
		t.Fatal("empty verification error returned empty message")
	}
}
