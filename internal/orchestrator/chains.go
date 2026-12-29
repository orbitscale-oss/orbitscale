package orchestrator

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"regexp"
	"slices"
	"strings"

	"github.com/orbitscale-oss/orbitscale/internal/store"
)

var (
	chainURLRe          = regexp.MustCompile(`https?://[^\s"'<>()\[\]{}]+`)
	chainCnameRe        = regexp.MustCompile(`(?i)\b([a-z0-9](?:[a-z0-9.-]*[a-z0-9])?\.[a-z]{2,})\b[^\n]{0,60}?\bCNAME\b[^\n]{0,30}?\b([a-z0-9](?:[a-z0-9.-]*[a-z0-9])?\.[a-z]{2,})\b`)
	chainSecretPatterns = []*regexp.Regexp{
		regexp.MustCompile(`AKIA[0-9A-Z]{16}`),
		regexp.MustCompile(`gh[pousr]_[A-Za-z0-9]{20,}`),
		regexp.MustCompile(`xox[baprs]-[A-Za-z0-9-]{10,}`),
		regexp.MustCompile(`sk-[A-Za-z0-9_-]{16,}`),
		regexp.MustCompile(`eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`),
	}
	chainGenericSecretRe = regexp.MustCompile(`(?i)\b(?:api[_-]?key|secret|token|password|authorization|bearer)["'\s:=]+([A-Za-z0-9._~+/=-]{12,})`)
)

type chainGraphNodeDraft struct {
	Kind         string
	Key          string
	Label        string
	Attrs        map[string]any
	Confidence   int
	EvidenceRefs []map[string]any
}

type chainGraphEdgeDraft struct {
	SrcDraftKey  string
	DstDraftKey  string
	Relation     string
	Label        string
	Confidence   int
	EvidenceRefs []map[string]any
}

type chainGraphDraft struct {
	nodes map[string]*chainGraphNodeDraft
	edges map[string]*chainGraphEdgeDraft
}

func newChainGraphDraft() *chainGraphDraft {
	return &chainGraphDraft{
		nodes: map[string]*chainGraphNodeDraft{},
		edges: map[string]*chainGraphEdgeDraft{},
	}
}

func chainDraftKey(kind, key string) string {
	return strings.ToLower(strings.TrimSpace(kind)) + "|" + strings.ToLower(strings.TrimSpace(key))
}

func chainClampInt(v, min, max int) int {
	if v < min {
		return min
	}
	if v > max {
		return max
	}
	return v
}

func (g *chainGraphDraft) addNode(kind, key, label string, confidence int, attrs map[string]any, refs ...map[string]any) string {
	kind = strings.ToLower(strings.TrimSpace(kind))
	key = strings.ToLower(strings.TrimSpace(key))
	if kind == "" || key == "" {
		return ""
	}
	dk := chainDraftKey(kind, key)
	node, ok := g.nodes[dk]
	if !ok {
		if attrs == nil {
			attrs = map[string]any{}
		}
		node = &chainGraphNodeDraft{Kind: kind, Key: key, Label: firstNonEmpty(strings.TrimSpace(label), key), Attrs: attrs, Confidence: chainClampInt(confidence, 0, 100)}
		g.nodes[dk] = node
	}
	if confidence > node.Confidence {
		node.Confidence = chainClampInt(confidence, 0, 100)
	}
	if strings.TrimSpace(label) != "" && node.Label == node.Key {
		node.Label = strings.TrimSpace(label)
	}
	for k, v := range attrs {
		if _, exists := node.Attrs[k]; !exists {
			node.Attrs[k] = v
		}
	}
	node.EvidenceRefs = mergeChainRefs(node.EvidenceRefs, refs, 12)
	return dk
}

func (g *chainGraphDraft) addEdge(srcDraftKey, dstDraftKey, relation, label string, confidence int, refs ...map[string]any) {
	if srcDraftKey == "" || dstDraftKey == "" || strings.TrimSpace(relation) == "" {
		return
	}
	relation = strings.ToLower(strings.TrimSpace(relation))
	ek := srcDraftKey + "|" + dstDraftKey + "|" + relation
	edge, ok := g.edges[ek]
	if !ok {
		edge = &chainGraphEdgeDraft{SrcDraftKey: srcDraftKey, DstDraftKey: dstDraftKey, Relation: relation, Label: label, Confidence: chainClampInt(confidence, 0, 100)}
		g.edges[ek] = edge
	}
	if confidence > edge.Confidence {
		edge.Confidence = chainClampInt(confidence, 0, 100)
	}
	edge.EvidenceRefs = mergeChainRefs(edge.EvidenceRefs, refs, 12)
}

func mergeChainRefs(dst []map[string]any, src []map[string]any, limit int) []map[string]any {
	if len(src) == 0 {
		return dst
	}
	seen := map[string]bool{}
	out := append([]map[string]any(nil), dst...)
	for _, ref := range out {
		if ref != nil {
			b, _ := json.Marshal(ref)
			seen[string(b)] = true
		}
	}
	for _, ref := range src {
		if ref == nil || len(out) >= limit {
			continue
		}
		b, _ := json.Marshal(ref)
		key := string(b)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, ref)
	}
	return out
}

func redactChainText(value string) string {
	value = strings.TrimSpace(value)
	for _, secret := range extractChainSecrets(value) {
		if len(secret) >= 6 {
			value = strings.ReplaceAll(value, secret, "[REDACTED]")
		}
	}
	return value
}

func extractChainSecrets(text string) []string {
	seen := map[string]bool{}
	out := make([]string, 0)
	add := func(s string) {
		s = strings.TrimSpace(strings.Trim(s, `"'`+"`"+`.,;)]}`))
		lower := strings.ToLower(s)
		if len(s) < 10 || strings.Contains(lower, "redacted") || strings.Contains(lower, "placeholder") || strings.Contains(lower, "example") || strings.Contains(lower, "your_") || strings.Contains(lower, "your-") {
			return
		}
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	for _, re := range chainSecretPatterns {
		for _, m := range re.FindAllString(text, -1) {
			add(m)
		}
	}
	for _, match := range chainGenericSecretRe.FindAllStringSubmatch(text, -1) {
		if len(match) > 1 {
			add(match[1])
		}
	}
	return out
}

func chainEvidenceRef(traceID, framework, taskID string, eventIndex int, field, excerpt string) map[string]any {
	ref := map[string]any{
		"trace_id": strings.TrimSpace(traceID), "framework": strings.ToLower(strings.TrimSpace(framework)),
		"task_id": strings.TrimSpace(taskID), "event_index": eventIndex,
		"field": strings.TrimSpace(field), "excerpt": truncateRunes(redactChainText(excerpt), 280),
	}
	for k, v := range ref {
		if s, ok := v.(string); ok && s == "" {
			delete(ref, k)
		}
	}
	return ref
}

func findingChainRefs(f *store.OrchestratorFinding, obs []store.OrchestratorObservation) []map[string]any {
	out := make([]map[string]any, 0, len(f.Sources)+len(obs))
	for _, src := range f.Sources {
		ref := map[string]any{
			"framework": strings.ToLower(strings.TrimSpace(src.Framework)),
			"task_id":   strings.TrimSpace(src.TaskID), "source_finding_id": strings.TrimSpace(src.SourceFindingID),
			"trace_id": strings.TrimSpace(src.TraceID), "observation_id": strings.TrimSpace(src.ObservationID),
			"source_kind": strings.TrimSpace(src.SourceKind), "finding_id": f.ID,
			"excerpt": truncateRunes(redactChainText(f.Title), 220),
		}
		out = append(out, ref)
	}
	if len(out) == 0 {
		out = append(out, map[string]any{"framework": "orchestrator", "finding_id": f.ID, "excerpt": truncateRunes(redactChainText(f.Title), 220)})
	}
	for _, o := range obs {
		if len(out) >= 14 {
			break
		}
		ref := map[string]any{
			"framework": strings.ToLower(strings.TrimSpace(o.Framework)), "task_id": o.TaskID,
			"trace_id": o.TraceID, "observation_id": o.ID, "source_finding_id": o.SourceFindingID,
			"finding_id": f.ID, "excerpt": truncateRunes(redactChainText(firstNonEmpty(o.Title, f.Title)), 220),
		}
		out = append(out, ref)
	}
	return mergeChainRefs(nil, out, 14)
}

func chainAnySlice(value any) []any {
	if rows, ok := value.([]any); ok {
		return rows
	}
	if rows, ok := value.([]map[string]any); ok {
		out := make([]any, len(rows))
		for i := range rows {
			out[i] = rows[i]
		}
		return out
	}
	return nil
}

func chainHostKind(host string) string {
	host = normalizeHost(host)
	if host == "" {
		return ""
	}
	if net.ParseIP(host) != nil {
		return "ip"
	}
	return "domain"
}

func chainTrimURL(raw string) string {
	return strings.TrimRight(strings.TrimSpace(raw), ".,;:!?)]}'\"`>")
}

func chainTextContains(text string, needles ...string) bool {
	for _, n := range needles {
		if strings.Contains(text, strings.ToLower(n)) {
			return true
		}
	}
	return false
}

func chainSeverityScore(severity string) int {
	switch store.NormalizeOrchestratorSeverity(severity) {
	case "critical":
		return 95
	case "high":
		return 80
	case "medium":
		return 60
	case "low":
		return 35
	default:
		return 20
	}
}

func addFindingToChainGraph(g *chainGraphDraft, f *store.OrchestratorFinding, obs []store.OrchestratorObservation, traceAssetKeys map[string][]string) {
	if f == nil {
		return
	}
	refs := findingChainRefs(f, obs)
	fNode := g.addNode("finding", f.ID, f.Title, chainClampInt(max(f.Confidence, 60), 0, 100), map[string]any{
		"severity": f.Severity, "validation_state": f.ValidationState, "vuln_class": f.VulnClass, "cwe": f.CWE,
		"asset": f.Asset, "repository": f.Repository, "file_path": f.FilePath, "url": f.URL,
	}, refs...)
	if fNode == "" {
		return
	}
	hosts := map[string]bool{}
	for _, raw := range []string{f.Asset, f.URL, f.Target} {
		if h := normalizeHost(raw); h != "" {
			hosts[h] = true
		}
		if h, _, _ := normalizeURL(raw); h != "" {
			hosts[h] = true
		}
	}
	assetNode := ""
	for h := range hosts {
		hk := chainHostKind(h)
		if hk == "" {
			continue
		}
		node := g.addNode(hk, h, h, 65, map[string]any{"host": h}, refs...)
		if assetNode == "" {
			assetNode = node
		}
		g.addEdge(node, fNode, "has_finding", "finding on asset", 65, refs...)
		for _, src := range f.Sources {
			if strings.TrimSpace(src.TraceID) != "" {
				traceAssetKeys[strings.ToLower(src.TraceID)] = append(traceAssetKeys[strings.ToLower(src.TraceID)], node)
			}
		}
	}
	if f.URL != "" {
		if host, fullURL, _ := normalizeURL(f.URL); host != "" && fullURL != "" {
			hk := chainHostKind(host)
			hostNode := g.addNode(hk, host, host, 65, map[string]any{"host": host}, refs...)
			epNode := g.addNode("endpoint", fullURL, fullURL, 65, map[string]any{"host": host, "url": fullURL}, refs...)
			g.addEdge(hostNode, epNode, "exposes", "serves endpoint", 65, refs...)
			g.addEdge(epNode, fNode, "has_finding", "finding on endpoint", 65, refs...)
			if assetNode == "" {
				assetNode = hostNode
			}
		}
	}
	repoKey := strings.ToLower(strings.TrimSpace(f.Repository))
	if repoKey != "" {
		repoNode := g.addNode("repository", repoKey, f.Repository, 65, map[string]any{"repository": f.Repository}, refs...)
		g.addEdge(repoNode, fNode, "has_finding", "finding in repository", 65, refs...)
		if assetNode == "" {
			assetNode = repoNode
		}
		if f.FilePath != "" {
			fileKey := repoKey + ":" + strings.TrimPrefix(strings.ToLower(strings.TrimSpace(f.FilePath)), "./")
			fileNode := g.addNode("file", fileKey, f.FilePath, 65, map[string]any{"repository": f.Repository, "file_path": f.FilePath}, refs...)
			g.addEdge(repoNode, fileNode, "contains", "contains file", 65, refs...)
			g.addEdge(fileNode, fNode, "has_finding", "finding in file", 65, refs...)
			assetNode = fileNode
		}
	}
	secretText := strings.Join([]string{f.Title, f.Summary, mustChainJSON(f.Evidence)}, " ")
	for _, secret := range extractChainSecrets(secretText) {
		secretNode := g.addNode("secret_ref", aliasHash(secret)[:24], "leaked credential", 65, map[string]any{"kind": "secret", "fingerprint": aliasHash(secret)[:16]}, refs...)
		ctxNode := assetNode
		if ctxNode == "" {
			ctxNode = fNode
		}
		g.addEdge(ctxNode, secretNode, "leaks", "finding evidence leaks credential", 65, refs...)
		if chainTextContains(strings.ToLower(secretText), "bearer", "authorization", "cookie", "session", "token") && assetNode != "" {
			g.addEdge(secretNode, assetNode, "authenticates", "leaked credential may authenticate to asset", 55, refs...)
		}
	}
	for _, m := range chainCnameRe.FindAllStringSubmatch(f.Summary+" "+f.Title, -1) {
		if len(m) >= 3 {
			srcHost := normalizeHost(m[1])
			dstHost := normalizeHost(m[2])
			if srcHost != "" && dstHost != "" && srcHost != dstHost {
				srcNode := g.addNode(chainHostKind(srcHost), srcHost, srcHost, 65, map[string]any{"host": srcHost}, refs...)
				dstNode := g.addNode(chainHostKind(dstHost), dstHost, dstHost, 60, map[string]any{"host": dstHost}, refs...)
				g.addEdge(srcNode, dstNode, "cname_to", "CNAME points to", 65, refs...)
			}
		}
	}
}

func mustChainJSON(value any) string {
	b, err := json.Marshal(value)
	if err != nil {
		return ""
	}
	return string(b)
}

func chainEventText(ev map[string]any) string {
	parts := []string{}
	for _, key := range []string{"summary", "text", "detail", "message", "label", "tool"} {
		if v := lookupString(ev, key); v != "" {
			parts = append(parts, v)
		}
	}
	if raw := anyMap(ev["raw"]); raw != nil {
		for _, key := range []string{"stdout", "stderr", "output", "body", "content", "command"} {
			if v := lookupString(raw, key); v != "" {
				parts = append(parts, v)
			}
		}
	}
	return strings.Join(parts, "\n")
}

func buildChainGraph(orgID, runID, scopeID string, traces []store.OrchestratorTraceBundle, findings []store.OrchestratorFinding, obs map[string][]store.OrchestratorObservation) *chainGraphDraft {
	_ = orgID
	_ = runID
	g := newChainGraphDraft()
	scopeDomain := ""
	for _, b := range traces {
		if h := normalizeHost(b.ScopeDomain); h != "" {
			scopeDomain = h
			break
		}
	}
	if scopeDomain != "" {
		g.addNode("domain", scopeDomain, scopeDomain, 70, map[string]any{"scope": true})
	}
	knownHosts := map[string]bool{}
	if scopeDomain != "" {
		knownHosts[scopeDomain] = true
	}
	traceAssetKeys := map[string][]string{}
	for i := range findings {
		f := &findings[i]
		addFindingToChainGraph(g, f, obs[f.ID], traceAssetKeys)
		for _, raw := range []string{f.Asset, f.URL, f.Target} {
			if h := normalizeHost(raw); h != "" {
				knownHosts[h] = true
			}
			if h, _, _ := normalizeURL(raw); h != "" {
				knownHosts[h] = true
			}
		}
	}
	addHost := func(host string, confidence int, refs ...map[string]any) (string, string) {
		host = normalizeHost(host)
		if host == "" {
			return "", ""
		}
		hk := chainHostKind(host)
		if hk == "" {
			return "", ""
		}
		node := g.addNode(hk, host, host, confidence, map[string]any{"host": host}, refs...)
		knownHosts[host] = true
		return hk, node
	}
	for _, b := range traces {
		var doc map[string]any
		if json.Unmarshal(b.Trace, &doc) != nil {
			continue
		}
		refFor := func(i int, field, excerpt string) map[string]any {
			return chainEvidenceRef(b.ID, b.Framework, b.TaskID, i, field, excerpt)
		}
		// Trace-level assets array (some frameworks store discovered assets there).
		for i, rawAsset := range chainAnySlice(doc["assets"]) {
			m := anyMap(rawAsset)
			if m == nil {
				continue
			}
			raw := firstNonEmpty(lookupString(m, "value", "host", "domain", "url", "ip"), lookupString(anyMap(m["data"]), "value", "host", "domain", "url", "ip"))
			if raw == "" {
				continue
			}
			if strings.Contains(raw, "://") {
				host, fullURL, _ := normalizeURL(raw)
				if host != "" {
					ref := refFor(i, "assets", raw)
					addHost(host, 55, ref)
					if fullURL != "" {
						hk, hn := addHost(host, 55, ref)
						if hk != "" {
							ep := g.addNode("endpoint", fullURL, fullURL, 55, map[string]any{"host": host, "url": fullURL}, ref)
							g.addEdge(hn, ep, "exposes", "serves endpoint", 55, ref)
						}
					}
				}
			} else if host := normalizeHost(raw); host != "" && (knownHosts[host] || (scopeDomain != "" && strings.HasSuffix(host, "."+scopeDomain))) {
				addHost(host, 55, refFor(i, "assets", raw))
			}
		}
		events := chainAnySlice(doc["events"])
		if len(b.Events) > 0 {
			var eventRows []any
			if json.Unmarshal(b.Events, &eventRows) == nil && len(eventRows) > 0 {
				events = eventRows
			}
		}
		for i, rawEvent := range events {
			ev := anyMap(rawEvent)
			if ev == nil {
				continue
			}
			text := chainEventText(ev)
			if strings.TrimSpace(text) == "" {
				continue
			}
			refs := []map[string]any{refFor(i, "event", text)}
			eventHosts := []string{}
			for _, rawURL := range chainURLRe.FindAllString(text, -1) {
				clean := chainTrimURL(rawURL)
				host, fullURL, _ := normalizeURL(clean)
				if host == "" {
					continue
				}
				inScope := knownHosts[host] || (scopeDomain != "" && (host == scopeDomain || strings.HasSuffix(host, "."+scopeDomain)))
				if !inScope && net.ParseIP(host) == nil {
					continue
				}
				hk, hn := addHost(host, 55, refs...)
				if hk == "" {
					continue
				}
				eventHosts = append(eventHosts, hn)
				if fullURL != "" {
					ep := g.addNode("endpoint", fullURL, fullURL, 55, map[string]any{"host": host, "url": fullURL}, refs...)
					g.addEdge(hn, ep, "exposes", "trace observed endpoint", 55, refs...)
				}
			}
			for _, m := range chainCnameRe.FindAllStringSubmatch(text, -1) {
				if len(m) < 3 {
					continue
				}
				srcHost, dstHost := normalizeHost(m[1]), normalizeHost(m[2])
				if srcHost == "" || dstHost == "" || srcHost == dstHost {
					continue
				}
				_, sn := addHost(srcHost, 60, refs...)
				_, dn := addHost(dstHost, 55, refs...)
				if sn != "" && dn != "" {
					g.addEdge(sn, dn, "cname_to", "trace observed CNAME", 60, refs...)
				}
			}
			for _, secret := range extractChainSecrets(text) {
				secretKey := aliasHash(secret)[:24]
				secretNode := g.addNode("secret_ref", secretKey, "leaked credential", 65, map[string]any{"kind": "secret", "fingerprint": aliasHash(secret)[:16]}, refs...)
				contexts := append([]string(nil), eventHosts...)
				if len(contexts) == 0 {
					contexts = append(contexts, traceAssetKeys[strings.ToLower(b.ID)]...)
				}
				if len(contexts) == 0 && scopeDomain != "" {
					if _, sn := addHost(scopeDomain, 60, refs...); sn != "" {
						contexts = append(contexts, sn)
					}
				}
				for _, ctx := range contexts {
					g.addEdge(ctx, secretNode, "leaks", "trace output leaks credential", 65, refs...)
				}
			}
		}
	}
	return g
}

func persistChainGraph(ctx context.Context, e *Engine, orgID, runID, scopeID string, g *chainGraphDraft) (map[string]string, map[string]*store.OrchestratorGraphNode, []store.OrchestratorGraphEdge, error) {
	nodeIDs := map[string]string{}
	nodesByID := map[string]*store.OrchestratorGraphNode{}
	nodeDraftKeys := make([]string, 0, len(g.nodes))
	for k := range g.nodes {
		nodeDraftKeys = append(nodeDraftKeys, k)
	}
	slices.Sort(nodeDraftKeys)
	for _, k := range nodeDraftKeys {
		d := g.nodes[k]
		node, err := e.Store.UpsertOrchestratorGraphNode(ctx, orgID, store.OrchestratorGraphNodeInput{
			ScopeID: scopeID, RunID: runID, Kind: d.Kind, Key: d.Key, Label: d.Label,
			Attrs: d.Attrs, Confidence: d.Confidence, EvidenceRefs: d.EvidenceRefs,
		})
		if err != nil {
			return nil, nil, nil, err
		}
		nodeIDs[k] = node.ID
		nodesByID[node.ID] = node
	}
	edgeKeys := make([]string, 0, len(g.edges))
	for k := range g.edges {
		edgeKeys = append(edgeKeys, k)
	}
	slices.Sort(edgeKeys)
	persistedEdges := make([]store.OrchestratorGraphEdge, 0, len(edgeKeys))
	for _, k := range edgeKeys {
		d := g.edges[k]
		srcID, dstID := nodeIDs[d.SrcDraftKey], nodeIDs[d.DstDraftKey]
		if srcID == "" || dstID == "" {
			continue
		}
		edge, err := e.Store.UpsertOrchestratorGraphEdge(ctx, orgID, store.OrchestratorGraphEdgeInput{
			ScopeID: scopeID, RunID: runID, SrcNodeID: srcID, DstNodeID: dstID,
			Relation: d.Relation, Label: d.Label, Confidence: d.Confidence, EvidenceRefs: d.EvidenceRefs,
		})
		if err != nil {
			return nil, nil, nil, err
		}
		persistedEdges = append(persistedEdges, *edge)
	}
	return nodeIDs, nodesByID, persistedEdges, nil
}

func mergeChainStepRefs(steps []store.OrchestratorChainStep) []map[string]any {
	refs := []map[string]any{}
	for _, s := range steps {
		refs = mergeChainRefs(refs, s.EvidenceRefs, 30)
	}
	if len(refs) > 24 {
		refs = refs[:24]
	}
	return refs
}

func chainInputDigest(traces []store.OrchestratorTraceBundle, findings []store.OrchestratorFinding) string {
	parts := []string{}
	for _, t := range traces {
		parts = append(parts, "t|"+strings.ToLower(t.Framework)+"|"+t.TaskID+"|"+t.SHA256)
	}
	for _, f := range findings {
		parts = append(parts, "f|"+f.ID+"|"+f.ValidationState+"|"+f.Fingerprint)
	}
	slices.Sort(parts)
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(sum[:16])
}

func (e *Engine) loadFindingObservations(ctx context.Context, orgID string, findings []store.OrchestratorFinding) map[string][]store.OrchestratorObservation {
	out := map[string][]store.OrchestratorObservation{}
	for i := range findings {
		f := &findings[i]
		obs, err := e.Store.ListOrchestratorObservationsForFinding(ctx, orgID, f.ID)
		if err == nil {
			out[f.ID] = obs
		}
	}
	return out
}

func (e *Engine) runChainStage(ctx context.Context, orgID, runID string, run *store.OrchestratorRun, traces []store.OrchestratorTraceBundle, findings []store.OrchestratorFinding) error {
	if err := e.Store.EnsureOrchestratorStep(ctx, orgID, runID, "chains", "Evaluate exploit chains across traces", 2); err != nil {
		return err
	}
	scopeID := ""
	if run != nil {
		scopeID = run.ScopeID
	}
	if err := e.beginStage(ctx, orgID, runID, "chains", "Preparing trace workspace for Pi chain agents"); err != nil {
		return err
	}
	observations := e.loadFindingObservations(ctx, orgID, findings)
	graph := buildChainGraph(orgID, runID, scopeID, traces, findings, observations)
	nodeIDs, _, persistedEdges, err := persistChainGraph(ctx, e, orgID, runID, scopeID, graph)
	if err != nil {
		return err
	}
	if e.Chain == nil {
		e.emitEvent(ctx, orgID, runID, store.OrchestratorRunEvent{
			RunID: runID, Session: "chains", Worker: "chains", Kind: "error", Label: "Chain agent unavailable", IsError: true,
			Message: "No Pi chain agent is configured (ORBITSCALE_CHAIN_AI_API_KEY missing); chain evaluation skipped.",
		})
		progress := map[string]any{"graph_nodes": len(nodeIDs), "graph_edges": len(persistedEdges), "chains": 0}
		summary := map[string]any{
			"graph_nodes": len(nodeIDs), "graph_edges": len(persistedEdges),
			"chains": 0, "chain_statuses": map[string]int{}, "chain_severity": map[string]int{},
			"chain_agent": map[string]any{"configured": false},
		}
		if _, err := e.Store.UpdateOrchestratorRunProgress(ctx, orgID, runID, progress, summary); err != nil {
			return err
		}
		return e.finishStage(ctx, orgID, runID, "chains", "Chain agent not configured; skipped chain evaluation",
			map[string]any{"chains": 0, "nodes": len(nodeIDs), "edges": len(persistedEdges)})
	}
	emit := func(ev store.OrchestratorRunEvent) {
		e.emitEvent(ctx, orgID, runID, ev)
	}
	chains, agentMeta, err := e.Chain.Run(ctx, e, orgID, runID, scopeID, run, traces, findings, observations, graph, emit)
	if err != nil {
		return err
	}
	digest := chainInputDigest(traces, findings)
	statusCounts := map[string]int{}
	severityCounts := map[string]int{}
	for i := range chains {
		c := &chains[i]
		if c.ScopeID == "" && scopeID != "" {
			c.ScopeID = scopeID
		}
		c.InputDigest = digest
		saved, err := e.Store.SaveOrchestratorChain(ctx, orgID, *c)
		if err != nil {
			return err
		}
		*c = *saved
		statusCounts[c.Status]++
		severityCounts[c.Severity]++
		if len(chains) <= 12 || c.Status == "validated" || c.Status == "partially_validated" {
			e.emitEvent(ctx, orgID, runID, store.OrchestratorRunEvent{
				RunID: runID, Session: "chains", Worker: "evaluator", Kind: "result",
				Label: "Chain · " + c.Status, Tool: c.Severity,
				Message: fmt.Sprintf("%s\n%s · %d%% confidence\n%s", c.Title, c.Status, c.Confidence, c.Summary),
				Data: map[string]any{
					"chain_id": c.ID, "status": c.Status, "severity": c.Severity,
					"confidence": c.Confidence, "impact_score": c.ImpactScore,
					"steps": len(c.Steps), "stage": "chains",
				},
			})
		}
	}
	progress := map[string]any{
		"graph_nodes": len(nodeIDs), "graph_edges": len(persistedEdges),
		"chains": len(chains),
	}
	summary := map[string]any{
		"graph_nodes": len(nodeIDs), "graph_edges": len(persistedEdges),
		"chains": len(chains), "chain_statuses": statusCounts, "chain_severity": severityCounts,
		"chain_input_digest": digest, "chain_agent": agentMeta,
	}
	if _, err := e.Store.UpdateOrchestratorRunProgress(ctx, orgID, runID, progress, summary); err != nil {
		return err
	}
	if err := e.finishStage(ctx, orgID, runID, "chains",
		fmt.Sprintf("Pi agents evaluated %d chain(s) from %d trace(s) and %d finding(s)", len(chains), len(traces), len(findings)),
		map[string]any{
			"chains": len(chains), "nodes": len(nodeIDs), "edges": len(persistedEdges),
			"statuses": statusCounts, "severity": severityCounts,
			"workers": agentMeta["workers"], "worker_candidates": agentMeta["worker_candidates"],
		}); err != nil {
		return err
	}
	return nil
}

// evaluateChainsForRun is used by chain-only runs that skip live validation.
func (e *Engine) evaluateChainsForRun(ctx context.Context, orgID, runID string, run *store.OrchestratorRun) error {
	traces, err := e.Store.ListOrchestratorAgentTraces(ctx, orgID, run.ScopeID)
	if err != nil {
		return err
	}
	findings, _, err := e.Store.ListOrchestratorFindings(ctx, store.OrchestratorFindingFilter{
		OrgID: orgID, ScopeID: run.ScopeID, Limit: 500,
	})
	if err != nil {
		return err
	}
	return e.runChainStage(ctx, orgID, runID, run, traces, findings)
}
