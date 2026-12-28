package cairn

import (
	"encoding/json"
	"net/url"
	"regexp"
	"strings"
)

const redacted = "[REDACTED]"

var (
	bearerPattern     = regexp.MustCompile(`(?i)(bearer\s+)[^\s",}]+`)
	jsonSecretPattern = regexp.MustCompile(
		`(?i)("(?:password|passwd|secret|token|access_token|refresh_token|api_key|auth_token)"\s*:\s*")[^"]*(")`,
	)
	plainSecretPattern = regexp.MustCompile(
		`(?i)((?:password|passwd|secret|token|access_token|refresh_token|api_key|auth_token)\s*[=:]\s*)[^\s,;}\]]+`,
	)
	errorURLPattern = regexp.MustCompile(`https?://[^\s"'<>\\]+`)
)

// PublicError removes the private origin and credential values from transport
// and API error text.
func (c *Client) PublicError(err error) string {
	if err == nil {
		return ""
	}
	return c.PublicText(err.Error())
}

// PublicText sanitizes stored or upstream text for the user-facing API.
func (c *Client) PublicText(text string) string {
	text = SanitizeErrorText(text)
	return c.PublicContentText(text)
}

// PublicContentText removes the private origin and credentials while leaving
// target URLs in confirmed evidence intact.
func (c *Client) PublicContentText(text string) string {
	text = bearerPattern.ReplaceAllString(text, `${1}`+redacted)
	text = jsonSecretPattern.ReplaceAllString(text, `${1}`+redacted+`${2}`)
	text = plainSecretPattern.ReplaceAllString(text, `${1}`+redacted)
	if c == nil {
		return text
	}
	base := strings.TrimSpace(c.cfg.BaseURL)
	if base != "" {
		text = strings.ReplaceAll(text, base, "Cairn")
		if u, err := url.Parse(base); err == nil && u.Host != "" {
			text = strings.ReplaceAll(text, u.Host, "cairn")
		}
	}
	for _, secret := range c.SensitiveValues() {
		if secret != "" {
			text = strings.ReplaceAll(text, secret, redacted)
		}
	}
	return text
}

// SanitizeErrorText is the framework-agnostic fallback.
func SanitizeErrorText(text string) string {
	text = bearerPattern.ReplaceAllString(text, `${1}`+redacted)
	text = jsonSecretPattern.ReplaceAllString(text, `${1}`+redacted+`${2}`)
	text = plainSecretPattern.ReplaceAllString(text, `${1}`+redacted)
	return errorURLPattern.ReplaceAllString(text, "[private URL]")
}

// PublicValue recursively removes the private origin and credential fields.
func (c *Client) PublicValue(value any) any {
	return c.publicValue(value, "")
}

func (c *Client) publicValue(value any, key string) any {
	if sensitiveResponseKey(key) {
		return redacted
	}
	switch v := value.(type) {
	case string:
		return c.PublicContentText(v)
	case []any:
		out := make([]any, len(v))
		for i := range v {
			out[i] = c.publicValue(v[i], "")
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(v))
		for childKey, child := range v {
			if sensitiveResponseKey(childKey) {
				continue
			}
			out[childKey] = c.publicValue(child, childKey)
		}
		return out
	default:
		raw, err := json.Marshal(value)
		if err != nil {
			return value
		}
		var decoded any
		if err := json.Unmarshal(raw, &decoded); err != nil {
			return value
		}
		switch decoded.(type) {
		case map[string]any, []any, string:
			return c.publicValue(decoded, key)
		default:
			return decoded
		}
	}
}

func sensitiveResponseKey(key string) bool {
	key = strings.ToLower(strings.TrimSpace(key))
	switch key {
	case "authorization", "cookie", "set-cookie", "password", "passwd", "secret",
		"client_secret", "token", "access_token", "refresh_token", "api_key",
		"auth_token", "private_key", "dispatch_profile", "dispatcher_profile",
		"console_url", "admin_url", "ui_url", "web_console_url":
		return true
	default:
		return strings.Contains(key, "password") || strings.Contains(key, "secret")
	}
}
