package scanpolicy

import (
	"strings"
	"testing"
)

func TestDirectiveCoversGeneralizedExclusionCategories(t *testing.T) {
	got := Directive()
	lower := strings.ToLower(got)
	// Never embed tenant- or vendor-specific product names.
	for _, forbidden := range []string{"ticko", "walletconnect"} {
		if strings.Contains(lower, forbidden) {
			t.Fatalf("directive must be generalized and omit %q: %s", forbidden, got)
		}
	}
	for _, want := range []string{
		Header,
		"UI or display bugs",
		"on-chain data",
		"wallet-connect/SDK project IDs",
		"pricing, oracle, accounting",
		"third-party applications",
		"outdated browsers",
		"social engineering",
		"publicly accessible login panels",
		"outdated-software claims without demonstrated security impact or code-confirmed exploitability",
		"<30 days",
		"DoS/DDoS",
		"Missing HTTP security headers",
		"Secure or HttpOnly",
		"OPTIONS/TRACE",
		"MX/SPF/DMARC",
		"benign or expected open ports",
		"Open redirects",
		"clickjacking/tapjacking",
		"Self-XSS",
		"login/logout CSRF",
		"session fixation",
		"CAPTCHA",
		"enumeration",
		"stack traces",
		"content spoofing",
		"Reflected File Download",
		"mixed-content scripts",
		"password-reset flow quirks",
		"MitM or local-access",
		"client-side HTTP response tampering",
		"Asset and service discovery remains in scope",
		"chained with an in-scope vulnerability",
	} {
		if !strings.Contains(lower, strings.ToLower(want)) {
			t.Fatalf("directive missing %q", want)
		}
	}
}

func TestCompactDirectiveFitsShannonReportGuidanceLimitWithHeadroom(t *testing.T) {
	got := CompactDirective()
	if runes := len([]rune(got)); runes > 400 {
		t.Fatalf("compact directive is %d runes, want <= 400 for operator headroom: %s", runes, got)
	}
	if !strings.HasPrefix(got, CompactHeader) {
		t.Fatalf("compact directive missing header: %s", got)
	}
	if !strings.Contains(got, "logic/oracle flaws in scope") {
		t.Fatalf("compact directive dropped logic/oracle carve-out: %s", got)
	}
}

func TestAppendAndCompactBoundedAreIdempotent(t *testing.T) {
	if got := Append(""); got != Directive() {
		t.Fatalf("empty append = %q", got)
	}
	first := Append("Focus on authentication flows.")
	if !strings.HasPrefix(first, "Focus on authentication flows.\n\n"+Header) {
		t.Fatalf("unexpected append = %q", first)
	}
	if second := Append(first); second != first {
		t.Fatalf("Append is not idempotent: %q", second)
	}

	if got := AppendCompactBounded("", 500); got != CompactDirective() {
		t.Fatalf("empty compact bounded = %q", got)
	}
	operatorGuidance := "Focus on multi-tenant authorization boundaries and checkout flows in the report."
	if got := AppendCompactBounded(operatorGuidance, 500); !strings.Contains(got, CompactHeader) {
		t.Fatalf("compact bounded dropped directive for %d-char operator guidance: %q", len([]rune(operatorGuidance)), got)
	} else if again := AppendCompactBounded(got, 500); again != got {
		t.Fatalf("AppendCompactBounded is not idempotent: %q", again)
	}
	longExisting := strings.Repeat("x", 200)
	if got := AppendCompactBounded(longExisting, 500); got != longExisting {
		t.Fatalf("AppendCompactBounded exceeded ceiling: len=%d", len([]rune(got)))
	}
}
