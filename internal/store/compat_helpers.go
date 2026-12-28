package store

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

func uniqueStrings(in []string) []string {
	seen := map[string]struct{}{}
	out := make([]string, 0, len(in))
	for _, v := range in {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		if _, ok := seen[v]; ok {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	return out
}

func nullUUID(v string) any {
	if strings.TrimSpace(v) == "" {
		return nil
	}
	return v
}

func FindingFingerprint(kind, asset, path string) string {
	h := sha256.New()
	h.Write([]byte(strings.ToLower(strings.TrimSpace(kind))))
	h.Write([]byte{0})
	h.Write([]byte(strings.ToLower(strings.TrimSpace(asset))))
	h.Write([]byte{0})
	h.Write([]byte(strings.TrimSpace(path)))
	return hex.EncodeToString(h.Sum(nil))[:32]
}

func normalizeSeverity(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "info", "low", "medium", "high", "critical":
		return strings.ToLower(strings.TrimSpace(v))
	}
	return "medium"
}
