// Package scanpolicy builds the default finding-exclusion directive that
// Orbitscale appends to framework scan instructions and verification briefs so
// autonomous agents exclude common out-of-scope and low-signal non-security
// classes from findings unless chained into demonstrated security or financial
// impact.
package scanpolicy

import "strings"

const (
	// Header identifies the full exclusion block for idempotent appending.
	Header = "Excluded non-security and out-of-scope findings (do not report):"

	// CompactHeader identifies the compact exclusion block used for frameworks
	// with strict prompt/guidance character limits (for example Shannon's
	// 500-character report.guidance ceiling).
	CompactHeader = "Exclude standalone out-of-scope noise (chains in scope):"
)

const fullDirective = Header + `
- UI or display bugs without meaningful security or financial impact, feature suggestions, intended behavior, documented quota, cooldown, or faucet limits, or price movements caused solely by market conditions, trade size, or thin liquidity (logic flaws enabling pricing, oracle, accounting, or state manipulation ARE in scope).
- Information the target intentionally makes public (including public on-chain data) and client-side identifiers in frontend code (analytics keys, login/OAuth provider app IDs, wallet-connect/SDK project IDs, publishable keys).
- Third-party applications or services, assets not owned by the target organization, issues affecting only outdated browsers/platforms or browser add-ons/active content, and social engineering, phishing, physical, or fraud activities.
- Raw scanner output, automated/active exploit tool dumps, theoretical issues, best-practice concerns, configuration observations without demonstrated security impact, publicly accessible login panels without proof of exploitation, outdated-software claims without demonstrated security impact or code-confirmed exploitability, recently disclosed (<30 days) 0-day vulnerabilities without target-specific impact, or client-side HTTP response tampering (for example editing a response locally in a proxy) without demonstrated server-side authorization bypass or state change.
- Denial of service (DoS/DDoS), spam (SMS, email, notifications), and brute-force or missing rate-limiting issues without clear demonstrated impact.
- Missing HTTP security headers, lack of Secure or HttpOnly cookie flags, OPTIONS/TRACE HTTP methods enabled, mixed HTTP/HTTPS content and mixed-content scripts, Host header issues without a PoC or code-confirmed path proving clear security impact, and generic infrastructure observations (certificates/TLS/SSL tweaks, DNS records such as MX/SPF/DMARC, benign or expected open ports such as standard HTTP/HTTPS without an exposed vulnerable or unauthenticated service, server banners).
- Open redirects, clickjacking/tapjacking (and issues only exploitable through clickjacking/tapjacking), Self-XSS that cannot exploit other users, login/logout CSRF, CSRF on anonymous forms (such as contact forms), session fixation, weak CAPTCHA or CAPTCHA bypass, user/account/email enumeration (including login or forgot-password error messages), password-reset flow quirks (such as error-message differences or non-exploitable link handling) that cannot compromise another user's account, descriptive error messages or stack traces, non-sensitive metadata or generic version disclosure without exploitable impact, content spoofing or text injection without HTML/CSS modification or an attack vector, Reflected File Download (RFD), and MitM or local-access attacks.
- Asset and service discovery remains in scope; exclude only standalone vulnerability findings in the classes above. Do not report, log, or waste turns chasing any excluded class as a standalone finding. Include an item only when chained with an in-scope vulnerability to demonstrate concrete security or financial impact.`

const compactDirective = CompactHeader +
	" UI/limits/liquidity (logic/oracle flaws in scope); public/client IDs; 3rd-party/unowned/phishing; unproven scanner/theory/version/panel/<30d-0day; DoS/spam/weak brute-force; headers/cookies/TLS/DNS/OPTIONS/mixed-content/Host; open redirect/clickjacking/self-XSS/login-anon CSRF/fixation/CAPTCHA/user enum/errors/spoofing/RFD/MitM."

// Directive returns the full finding-exclusion directive.
func Directive() string {
	return fullDirective
}

// CompactDirective returns the concise finding-exclusion directive designed to
// fit inside tight upstream character ceilings (<= 400 runes, leaving headroom
// for operator guidance inside Shannon's 500-rune report.guidance limit).
func CompactDirective() string {
	return compactDirective
}

// Append appends the full finding-exclusion directive to existing task text.
// It is idempotent and preserves existing operator text.
func Append(existing string) string {
	existing = strings.TrimSpace(existing)
	if strings.Contains(existing, Header) {
		return existing
	}
	if existing == "" {
		return fullDirective
	}
	return existing + "\n\n" + fullDirective
}

// AppendCompactBounded appends the compact finding-exclusion directive only
// when the combined text stays within maxRunes. Existing operator text is never
// truncated or replaced, and the call is idempotent.
func AppendCompactBounded(existing string, maxRunes int) string {
	existing = strings.TrimSpace(existing)
	if strings.Contains(existing, Header) || strings.Contains(existing, CompactHeader) {
		return existing
	}
	out := compactDirective
	if existing != "" {
		out = existing + "\n\n" + compactDirective
	}
	if maxRunes > 0 && len([]rune(out)) > maxRunes {
		return existing
	}
	return out
}
