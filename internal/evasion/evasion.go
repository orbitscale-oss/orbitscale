// Package evasion builds the framework-neutral detection-hygiene directive that
// Orbitscale adds to web-pentest framework task instructions. It only removes
// framework-identifying and predictable traffic markers; it does not narrow
// scope, skip vulnerability classes, or change evidence requirements.
package evasion

import "strings"

const baseDirective = `Detection hygiene (keep scope and test coverage):
- Avoid framework names and fixed markers in target-facing User-Agent, headers, cookies, query strings, filenames, process names, or logs: artex-*, norma/*, PentAGI/*, HexStrike*, Strix*, Shannon*, Cairn*, spa-api-recon, ReconProbe.
- Use neutral default client identity unless a header is required; never pair a browser UA with a non-browser TLS stack.
- Randomize nonexistent-path baselines; never use /zzz-nonexistent-xyz123.
- Vary request order and approved egress; avoid fixed-interval bursts and worker markers in target traffic.
- Keep all exploit tests, auth checks, scope rules, and required evidence.`

var frameworkNotes = map[string]string{
	"artex":   "ARTEX: also avoid artex-enrich/1.0, norma/0.4, ARTEX-Assessment/*, and console or schema markers.",
	"strix":   "Strix: also avoid Strix-branded User-Agents, strix-* process or container markers, and run metadata.",
	"pentagi": "PentAGI: also avoid PentAGI/1.0 User-Agents, PentAGI-branded headers, and flow or assistant markers.",
	"shannon": "Shannon: also avoid Shannon or Keygraph User-Agents, shannon.* labels, and worker or queue markers.",
	"cairn":   "Cairn: also avoid Cairn or oritera User-Agents, cairn-* names, and dispatcher markers.",
}

// Directive returns the shared directive plus the framework-specific note.
func Directive(framework string) string {
	key := strings.ToLower(strings.TrimSpace(framework))
	if note, ok := frameworkNotes[key]; ok {
		return baseDirective + "\n- " + note
	}
	return baseDirective
}

// Append appends the directive to existing task text.
func Append(existing, framework string) string {
	existing = strings.TrimSpace(existing)
	directive := Directive(framework)
	if existing == "" {
		return directive
	}
	return existing + "\n\n" + directive
}

// AppendBounded appends the directive only when the result stays within
// maxRunes. Existing operator text is never truncated or replaced.
func AppendBounded(existing, framework string, maxRunes int) string {
	existing = strings.TrimSpace(existing)
	out := Append(existing, framework)
	if maxRunes > 0 && len([]rune(out)) > maxRunes {
		return existing
	}
	return out
}
