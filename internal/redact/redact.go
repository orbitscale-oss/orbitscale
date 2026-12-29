// Package redact removes credentials and other sensitive values from URLs,
// audit payloads, and log fields. It is intentionally conservative: when a
// value looks like a secret, the whole value is replaced rather than partially
// masked in a way that could still leak enough entropy to guess it.
package redact

import (
	"net/url"
	"strings"
)

const mask = "[REDACTED]"

var sensitiveKeys = map[string]struct{}{
	"api_key": {}, "apikey": {}, "authorization": {}, "cookie": {},
	"client_secret": {}, "password": {}, "passwd": {}, "secret": {},
	"token": {}, "access_token": {}, "refresh_token": {},
	"session": {}, "session_token": {}, "webhook_url": {},
	"webhook_cipher": {}, "private_key": {}, "signature": {},
	"set-cookie": {}, "dsn": {}, "database_url": {}, "bootstrap_key": {},
}

func isSensitiveKey(key string) bool {
	if _, ok := sensitiveKeys[key]; ok {
		return true
	}
	for _, needle := range []string{"secret", "password", "passwd", "token", "api_key", "apikey", "private_key", "database_url", "dsn"} {
		if strings.Contains(key, needle) {
			return true
		}
	}
	return strings.HasSuffix(key, "_key")
}

// URL returns a log-safe representation of raw. User info, query parameters,
// and fragments are removed because Slack/webhook URLs carry the secret in the
// path and signed URLs carry it in the query string.
func URL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil {
		return mask
	}
	u.User = nil
	u.RawQuery = ""
	u.Fragment = ""
	u.RawFragment = ""
	if u.Host == "" {
		return mask
	}
	out := u.Scheme + "://" + u.Host
	if path := strings.TrimSuffix(u.EscapedPath(), "/"); path != "" {
		parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
		if len(parts) > 0 && parts[0] != "" {
			out += "/" + parts[0] + "/…"
		}
	}
	return out
}

// Email masks the local part but keeps the domain useful for operations.
func Email(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	local, domain, ok := strings.CutLast(value, "@")
	if !ok || local == "" || domain == "" {
		return mask
	}
	if len(local) <= 1 {
		return "*@" + domain
	}
	return local[:1] + "***@" + domain
}

// String masks a value that is known to be sensitive.
func String(value string) string {
	if strings.TrimSpace(value) == "" {
		return ""
	}
	return mask
}

// Map redacts well-known sensitive keys recursively in an audit or log map.
// It copies maps/slices so callers can keep the original for their own storage.
func Map(in map[string]any) map[string]any {
	if len(in) == 0 {
		return in
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		key := strings.ToLower(strings.TrimSpace(k))
		if isSensitiveKey(key) {
			out[k] = mask
			continue
		}
		switch key {
		case "url", "webhook", "webhook_url":
			if s, ok := v.(string); ok {
				out[k] = URL(s)
				continue
			}
		case "email", "recipient":
			if s, ok := v.(string); ok {
				out[k] = Email(s)
				continue
			}
		}
		out[k] = redactValue(v)
	}
	return out
}

func redactValue(v any) any {
	switch typed := v.(type) {
	case map[string]any:
		return Map(typed)
	case []any:
		out := make([]any, len(typed))
		for i, item := range typed {
			out[i] = redactValue(item)
		}
		return out
	default:
		return v
	}
}
