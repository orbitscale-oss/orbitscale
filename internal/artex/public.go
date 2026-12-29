package artex

import (
	"net/url"
	"regexp"
	"strings"
)

const redacted = "[REDACTED]"

var (
	bearerPattern     = regexp.MustCompile(`(?i)(bearer\s+)[^\s",}]+`)
	jsonSecretPattern = regexp.MustCompile(
		`(?i)("(?:password|passwd|secret|token|access_token|refresh_token|api_key)"\s*:\s*")[^"]*(")`,
	)
	plainSecretPattern = regexp.MustCompile(
		`(?i)((?:password|passwd|secret|token|access_token|refresh_token|api_key)\s*[=:]\s*)[^\s,;}\]]+`,
	)
	errorURLPattern  = regexp.MustCompile(`https?://[^\s"'<>\\]+`)
	urlCredentialPat = regexp.MustCompile(`(?i)(https?://)[^/@\s]+@`)
)

// PublicError returns an operator-facing error without the private framework
// origin or credential-like values embedded in transport/API error text.
func (c *Client) PublicError(err error) string {
	if err == nil {
		return ""
	}
	return c.PublicText(err.Error())
}

// PublicText applies the same framework-origin and credential redaction rules
// to a stored error or response fragment.
func (c *Client) PublicText(text string) string {
	text = SanitizeErrorText(text)
	return c.redactOrigin(text)
}

// PublicContentText redacts credentials and the private ARTEX origin from
// user-facing content while preserving legitimate target URLs in reports,
// findings exports, and evidence text.
func (c *Client) PublicContentText(text string) string {
	text = bearerPattern.ReplaceAllString(text, `${1}`+redacted)
	text = jsonSecretPattern.ReplaceAllString(text, `${1}`+redacted+`${2}`)
	text = plainSecretPattern.ReplaceAllString(text, `${1}`+redacted)
	text = sanitizeURLSecrets(text)
	return c.redactOrigin(text)
}

func (c *Client) redactOrigin(text string) string {
	if c == nil {
		return text
	}
	base := strings.TrimSpace(c.cfg.BaseURL)
	if base != "" {
		text = strings.ReplaceAll(text, base, "ARTEX")
		if u, parseErr := url.Parse(base); parseErr == nil && u.Host != "" {
			text = strings.ReplaceAll(text, u.Host, "ARTEX")
		}
	}
	return text
}

// SanitizeErrorText is the framework-agnostic fallback used for stored errors
// after a connector has been disabled or replaced.
func SanitizeErrorText(text string) string {
	text = bearerPattern.ReplaceAllString(text, `${1}`+redacted)
	text = jsonSecretPattern.ReplaceAllString(text, `${1}`+redacted+`${2}`)
	text = plainSecretPattern.ReplaceAllString(text, `${1}`+redacted)
	return errorURLPattern.ReplaceAllString(text, "[private URL]")
}

// PublicValue recursively removes the private framework origin and
// credential-like fields before a framework response reaches the browser.
func (c *Client) PublicValue(value any) any {
	return c.publicValue(value, "")
}

func (c *Client) publicValue(value any, key string) any {
	if sensitiveResponseKey(key) {
		return redacted
	}
	switch v := value.(type) {
	case string:
		v = sanitizeURLSecrets(v)
		if c == nil {
			return v
		}
		base := strings.TrimSpace(c.cfg.BaseURL)
		if base == "" {
			return v
		}
		v = strings.ReplaceAll(v, base, "ARTEX")
		if u, err := url.Parse(base); err == nil && u.Host != "" {
			v = strings.ReplaceAll(v, u.Host, "ARTEX")
		}
		return v
	case []any:
		out := make([]any, len(v))
		for i := range v {
			out[i] = c.publicValue(v[i], "")
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(v))
		for childKey, child := range v {
			out[childKey] = c.publicValue(child, childKey)
		}
		return out
	default:
		return v
	}
}

func sensitiveResponseKey(key string) bool {
	key = strings.ToLower(strings.TrimSpace(key))
	switch key {
	case "authorization", "cookie", "set-cookie", "password", "passwd", "secret",
		"client_secret", "client_secret_key", "token", "admin_token", "api_token",
		"access_token", "refresh_token", "api_key", "private_key", "custom_headers",
		"console_url", "admin_url", "ui_url", "web_console_url":
		return true
	default:
		return strings.Contains(key, "password") || strings.Contains(key, "secret") ||
			strings.HasSuffix(key, "_api_key") || strings.HasSuffix(key, "_token")
	}
}

func sanitizeURLSecrets(text string) string {
	return urlCredentialPat.ReplaceAllString(text, `${1}`+redacted+`@`)
}
