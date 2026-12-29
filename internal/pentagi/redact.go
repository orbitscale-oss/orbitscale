package pentagi

import (
	"cmp"
	"encoding/json"
	"slices"
	"strings"
)

// CredentialsMarker introduces the server-only credential block appended to a
// PentAGI flow instruction.
const CredentialsMarker = "\n\nAuthorized target credentials and headers (use only within scope):\n"

// Redact removes target credential values and header values from framework
// data before it crosses the Orbitscale API boundary.
func Redact(value any, frameworkInput string) any {
	secrets := credentialSecrets(frameworkInput)
	if len(secrets) == 0 {
		return value
	}
	raw, err := json.Marshal(value)
	if err != nil {
		return value
	}
	var generic any
	if err := json.Unmarshal(raw, &generic); err != nil {
		return value
	}
	return redactValue(generic, secrets)
}

// RedactText applies the same credential redaction to textual framework output.
func RedactText(value, frameworkInput string) string {
	return redactValue(value, credentialSecrets(frameworkInput)).(string)
}

// RedactSensitive masks secret-looking fields in connector-control-plane
// responses. Unlike flow-output redaction this does not need a known credential
// value: provider extra bodies and account objects may contain user-supplied
// keys that are absent from the originating flow instruction.
func RedactSensitive(value any) any {
	switch typed := value.(type) {
	case map[string]any:
		out := make(map[string]any, len(typed))
		for key, child := range typed {
			if sensitiveControlKey(strings.ToLower(strings.TrimSpace(key))) {
				out[key] = "[REDACTED]"
				continue
			}
			out[key] = RedactSensitive(child)
		}
		return out
	case []any:
		out := make([]any, len(typed))
		for index, child := range typed {
			out[index] = RedactSensitive(child)
		}
		return out
	default:
		return value
	}
}

func sensitiveControlKey(key string) bool {
	switch key {
	case "password", "passwd", "secret", "token", "api_key", "apikey", "authorization",
		"cookie", "credentials", "api_token", "access_token", "refresh_token":
		return true
	}
	return strings.HasSuffix(key, "_token") ||
		strings.HasSuffix(key, "_secret") ||
		strings.HasSuffix(key, "_password") ||
		strings.Contains(key, "api_key") ||
		strings.Contains(key, "access_key")
}

func credentialSecrets(frameworkInput string) []string {
	index := strings.LastIndex(frameworkInput, CredentialsMarker)
	if index < 0 {
		return nil
	}
	var credentials []map[string]any
	if err := json.Unmarshal([]byte(frameworkInput[index+len(CredentialsMarker):]), &credentials); err != nil {
		return nil
	}
	seen := map[string]struct{}{}
	secrets := make([]string, 0, len(credentials)*2)
	var collect func(any, bool)
	collect = func(value any, sensitive bool) {
		switch typed := value.(type) {
		case map[string]any:
			for key, child := range typed {
				lower := strings.ToLower(strings.TrimSpace(key))
				collect(child, sensitive || sensitiveCredentialKey(lower))
			}
		case []any:
			for _, child := range typed {
				collect(child, sensitive)
			}
		case string:
			secret := strings.TrimSpace(typed)
			if !sensitive || secret == "" {
				return
			}
			if _, ok := seen[secret]; ok {
				return
			}
			seen[secret] = struct{}{}
			secrets = append(secrets, secret)
		}
	}
	for _, credential := range credentials {
		collect(credential, false)
	}
	slices.SortFunc(secrets, func(a, b string) int { return cmp.Compare(len(b), len(a)) })
	return secrets
}

func sensitiveCredentialKey(key string) bool {
	if key == "headers" || strings.HasSuffix(key, "_headers") || strings.Contains(key, "authentication") {
		return true
	}
	for _, marker := range []string{
		"password", "passwd", "pass", "secret", "token", "api_key", "apikey",
		"cookie", "authorization", "username", "user", "login", "credential",
	} {
		if strings.Contains(key, marker) {
			return true
		}
	}
	return false
}

func redactValue(value any, secrets []string) any {
	switch typed := value.(type) {
	case map[string]any:
		for key, child := range typed {
			typed[key] = redactValue(child, secrets)
		}
		return typed
	case []any:
		for index, child := range typed {
			typed[index] = redactValue(child, secrets)
		}
		return typed
	case string:
		for _, secret := range secrets {
			if len(secret) >= 3 {
				typed = strings.ReplaceAll(typed, secret, "[REDACTED]")
				if encoded, err := json.Marshal(secret); err == nil && len(encoded) >= 2 {
					escaped := string(encoded[1 : len(encoded)-1])
					if escaped != secret {
						typed = strings.ReplaceAll(typed, escaped, "[REDACTED]")
					}
				}
			} else if typed == secret {
				typed = "[REDACTED]"
			}
		}
		return typed
	default:
		return value
	}
}
