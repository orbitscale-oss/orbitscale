package query

import (
	"strings"
)

// Graph-aware host predicates. These compile to bounded recursive CTEs over
// graph_nodes/graph_edges and only match a host when a materialized node maps
// to it (by IP or hostname) inside the same tenant as an org asset.

var graphNodeKinds = map[string]bool{
	"internet": true, "domain": true, "subdomain": true, "ip": true,
	"service": true, "endpoint": true, "origin": true, "asn": true,
	"cloud_account": true, "iam_role": true, "identity": true, "secret": true,
	"data_store": true, "agent": true, "mcp_server": true, "tool": true,
	"certificate": true, "auth_boundary": true, "capability": true, "cdn": true,
}

func (c *compiler) specialHostTerm(t *Term) (string, error) {
	switch t.Field.Name {
	case "path.from":
		return c.pathReach(t, false)
	case "path.to":
		return c.pathReach(t, true)
	case "path.via":
		return c.pathVia(t)
	case "path.depth":
		return c.pathDepth(t)
	case "path.auth":
		return c.nodeAttrText(t, "auth", "none")
	case "path.risk":
		return c.pathRisk(t)
	case "path.verified":
		return c.nodeBool(t, "verified")
	case "exposure.origin_bypass":
		return c.exposureBool(t, "origin_bypass")
	case "exposure.unauth":
		return c.exposureBool(t, "unauth")
	case "exposure.agent_tool":
		return c.exposureBool(t, "agent_tool")
	}
	return "", errAt(t.P, t.Value, "unsupported graph predicate", "call /v1/schema for graph fields")
}

func (c *compiler) graphSelector(alias, raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	lower := strings.ToLower(raw)
	if raw == "" {
		return "TRUE", nil
	}
	switch lower {
	case "internet":
		return alias + ".kind='internet'", nil
	case "cloud", "aws":
		return alias + ".kind=" + c.arg("cloud_account"), nil
	case "role", "iam":
		return alias + ".kind=" + c.arg("iam_role"), nil
	case "data", "datastore":
		return alias + ".kind=" + c.arg("data_store"), nil
	case "sensor", "sensor_host", "sensor-host":
		return "(" + alias + ".kind='agent' OR " + alias + ".attrs ? 'sensor_id')", nil
	case "private", "private_ip", "private-ip", "internal":
		return "(" + alias + ".kind='ip' AND (" + alias + ".attrs->>'private'='true' OR " +
			alias + ".key ~ '^(10\\.|127\\.|192\\.168\\.|172\\.(1[6-9]|2[0-9]|3[01])\\.)'))", nil
	case "critical":
		return "(" + alias + ".attrs->>'criticality'='critical' OR " + alias + ".attrs->>'risk'='critical')", nil
	case "admin":
		return "(" + alias + ".kind='endpoint' AND (" + alias + ".attrs->>'probe' IN ('admin_ui','admin_api') OR " +
			alias + ".attrs->>'path' LIKE '/admin%' OR " + alias + ".label ILIKE '%/admin%'))", nil
	case "agent_tool", "agent-tool":
		return "(" + alias + ".kind='tool' OR " + alias + ".attrs->>'exposure_type'='agent_tool')", nil
	case "unauth":
		return "(" + alias + ".attrs->>'auth'='none')", nil
	case "origin_bypass", "origin-bypass", "bypass":
		return "(" + alias + ".kind='origin' OR " + alias + ".attrs->>'exposure_type'='origin_bypass' OR " +
			alias + ".attrs->>'origin_bypass'='true')", nil
	}
	if i := strings.Index(raw, ":"); i > 0 {
		kind := strings.ToLower(strings.TrimSpace(raw[:i]))
		key := strings.ToLower(strings.TrimSpace(raw[i+1:]))
		if graphNodeKinds[kind] && key != "" {
			return "(" + alias + ".kind=" + c.arg(kind) + " AND " + alias + ".key=" + c.arg(key) + ")", nil
		}
	}
	if graphNodeKinds[lower] {
		return alias + ".kind=" + c.arg(lower), nil
	}
	ph := c.arg(lower)
	return "(" + alias + ".key=" + ph + " OR " + alias + ".label ILIKE '%'||" + ph + "||'%')", nil
}

// graphNodeOnHost maps a graph node alias to the host row in the outer query.
// The org_assets join is what keeps path predicates tenant-isolated.
func (c *compiler) graphNodeOnHost(alias string) string {
	orgFilter := ""
	oaFilter := ""
	if c.orgID != "" {
		ph := c.arg(c.orgID)
		orgFilter = " AND " + alias + ".org_id=" + ph + "::uuid"
		oaFilter = " AND oa.org_id=" + ph + "::uuid"
	}
	return "((" +
		"(" + alias + ".kind='ip' AND lower(" + alias + ".key)=host(h.ip))" +
		" OR (" + alias + ".kind IN ('domain','subdomain') AND EXISTS (" +
		"SELECT 1 FROM unnest(h.hostnames) hh WHERE lower(hh)=" + alias + ".key))" +
		" OR (coalesce(" + alias + ".attrs->>'ip','') <> '' AND " + alias + ".attrs->>'ip'=host(h.ip))" +
		" OR (coalesce(" + alias + ".attrs->>'host','') <> '' AND (" +
		alias + ".attrs->>'host'=host(h.ip) OR EXISTS (" +
		"SELECT 1 FROM unnest(h.hostnames) hh WHERE lower(hh)=" + alias + ".attrs->>'host')))" +
		")" + orgFilter + " AND " + alias + ".org_id IN (SELECT oa.org_id FROM org_assets oa WHERE oa.host_id=h.id" + oaFilter + "))"
}

func (c *compiler) seedOrgFilter(alias string) string {
	if c.orgID == "" {
		return ""
	}
	return " AND " + alias + ".org_id=" + c.arg(c.orgID) + "::uuid"
}

func (c *compiler) pathReach(t *Term, reverse bool) (string, error) {
	start, err := c.graphSelector("n", t.Value)
	if err != nil {
		return "", err
	}
	seedOrg := c.seedOrgFilter("n")
	next, join := "e.dst_id", "e.src_id"
	if reverse {
		next, join = "e.src_id", "e.dst_id"
	}
	sql := "EXISTS (WITH RECURSIVE gw(cur, org, depth, visited) AS (" +
		"SELECT n.id, n.org_id, 0, ARRAY[n.id] FROM graph_nodes n WHERE (" + start + ")" + seedOrg +
		" UNION ALL " +
		"SELECT " + next + ", gw.org, gw.depth + CASE WHEN nn.kind IN ('auth_boundary','capability','certificate','asn','cdn') THEN 0 ELSE 1 END, gw.visited || " + next +
		" FROM gw JOIN graph_edges e ON " + join + "=gw.cur AND e.org_id=gw.org" +
		" JOIN graph_nodes nn ON nn.id=" + next + " AND nn.org_id=gw.org" +
		" WHERE gw.depth < 6 AND NOT (" + next + " = ANY(gw.visited))" +
		" AND graph_edge_permitted(e.src_kind, e.kind, e.dst_kind)" +
		") SELECT 1 FROM gw JOIN graph_nodes n ON n.id=gw.cur WHERE " + c.graphNodeOnHost("n") + ")"
	if normalizeOp(t.Op) == "<>" {
		return "NOT (" + sql + ")", nil
	}
	return sql, nil
}

func (c *compiler) pathVia(t *Term) (string, error) {
	start, err := c.graphSelector("n", t.Value)
	if err != nil {
		return "", err
	}
	seedOrg := c.seedOrgFilter("n")
	reachHost := func(reverse bool) string {
		next, join := "e.dst_id", "e.src_id"
		if reverse {
			next, join = "e.src_id", "e.dst_id"
		}
		return "EXISTS (WITH RECURSIVE gw(cur, org, depth, visited) AS (" +
			"SELECT n.id, n.org_id, 0, ARRAY[n.id] FROM graph_nodes n WHERE (" + start + ")" + seedOrg +
			" UNION ALL SELECT " + next + ", gw.org, gw.depth + CASE WHEN nn.kind IN ('auth_boundary','capability','certificate','asn','cdn') THEN 0 ELSE 1 END, gw.visited || " + next +
			" FROM gw JOIN graph_edges e ON " + join + "=gw.cur AND e.org_id=gw.org" +
			" JOIN graph_nodes nn ON nn.id=" + next + " AND nn.org_id=gw.org" +
			" WHERE gw.depth < 6 AND NOT (" + next + " = ANY(gw.visited))" +
			" AND graph_edge_permitted(e.src_kind, e.kind, e.dst_kind)" +
			") SELECT 1 FROM gw JOIN graph_nodes n ON n.id=gw.cur WHERE " + c.graphNodeOnHost("n") + ")"
	}
	// Via means the host sits on a path through the named entity in either
	// direction; both sides are bounded to six hops and cycle protected.
	sql := "(" + reachHost(false) + " OR " + reachHost(true) + ")"
	if normalizeOp(t.Op) == "<>" {
		return "NOT (" + sql + ")", nil
	}
	return sql, nil
}

func (c *compiler) pathDepth(t *Term) (string, error) {
	start, err := c.graphSelector("n", "internet")
	if err != nil {
		return "", err
	}
	seedOrg := c.seedOrgFilter("n")
	cond, err := c.intPredicate(t.P, "gw.depth", normalizeOp(t.Op), t.Value)
	if err != nil {
		return "", err
	}
	sql := "EXISTS (WITH RECURSIVE gw(cur, org, depth, visited) AS (" +
		"SELECT n.id, n.org_id, 0, ARRAY[n.id] FROM graph_nodes n WHERE (" + start + ")" + seedOrg +
		" UNION ALL SELECT e.dst_id, gw.org, gw.depth + CASE WHEN nn.kind IN ('auth_boundary','capability','certificate','asn','cdn') THEN 0 ELSE 1 END, gw.visited || e.dst_id" +
		" FROM gw JOIN graph_edges e ON e.src_id=gw.cur AND e.org_id=gw.org" +
		" JOIN graph_nodes nn ON nn.id=e.dst_id AND nn.org_id=gw.org" +
		" WHERE gw.depth < 6 AND NOT (e.dst_id = ANY(gw.visited))" +
		" AND graph_edge_permitted(e.src_kind, e.kind, e.dst_kind)" +
		") SELECT 1 FROM gw JOIN graph_nodes n ON n.id=gw.cur WHERE (" + cond + ") AND " + c.graphNodeOnHost("n") + ")"
	return sql, nil
}

func (c *compiler) nodeAttrText(t *Term, attr, def string) (string, error) {
	op := normalizeOp(t.Op)
	value := strings.ToLower(strings.TrimSpace(t.Value))
	if value == "" {
		value = def
	}
	cond := "coalesce(n.attrs->>'" + attr + "','')=" + c.arg(value)
	sql := "EXISTS (SELECT 1 FROM graph_nodes n WHERE (" + cond + ") AND " + c.graphNodeOnHost("n") + ")"
	if op == "<>" {
		return "NOT (" + sql + ")", nil
	}
	return sql, nil
}

func (c *compiler) pathRisk(t *Term) (string, error) {
	op := normalizeOp(t.Op)
	value := strings.ToLower(strings.TrimSpace(t.Value))
	if op == "=" || op == "<>" {
		sql := "EXISTS (SELECT 1 FROM graph_nodes n WHERE lower(coalesce(n.attrs->>'risk',''))=" +
			c.arg(value) + " AND " + c.graphNodeOnHost("n") + ")"
		if op == "<>" {
			return "NOT (" + sql + ")", nil
		}
		return sql, nil
	}
	rank := "CASE lower(coalesce(n.attrs->>'risk','')) " +
		"WHEN 'critical' THEN 5 WHEN 'high' THEN 4 WHEN 'medium' THEN 3 " +
		"WHEN 'low' THEN 2 WHEN 'info' THEN 1 ELSE 0 END"
	want := "CASE " + c.arg(value) + " WHEN 'critical' THEN 5 WHEN 'high' THEN 4 " +
		"WHEN 'medium' THEN 3 WHEN 'low' THEN 2 WHEN 'info' THEN 1 ELSE 0 END"
	sql := "EXISTS (SELECT 1 FROM graph_nodes n WHERE (" + rank + " " + op + " " + want + ") AND " +
		c.graphNodeOnHost("n") + ")"
	return sql, nil
}

func (c *compiler) nodeBool(t *Term, attr string) (string, error) {
	return c.graphBool(t, "coalesce(CASE WHEN lower(n.attrs->>'"+attr+"') IN ('true','false') THEN (n.attrs->>'"+attr+"')::boolean END,false)")
}

func (c *compiler) exposureBool(t *Term, exposure string) (string, error) {
	var cond string
	switch exposure {
	case "origin_bypass":
		cond = "(n.kind='origin' OR n.attrs->>'exposure_type'='origin_bypass' OR n.attrs->>'origin_bypass'='true')"
	case "unauth":
		cond = "(n.attrs->>'auth'='none')"
	case "agent_tool":
		cond = "(n.kind='tool' OR n.attrs->>'exposure_type'='agent_tool')"
	default:
		return "", errAt(t.P, t.Value, "unsupported exposure predicate", "")
	}
	return c.graphBool(t, cond)
}

func (c *compiler) graphBool(t *Term, cond string) (string, error) {
	b, err := parseBool(t.Value)
	if err != nil {
		return "", errAt(t.P, t.Value, "invalid boolean", "use true or false")
	}
	sql := "EXISTS (SELECT 1 FROM graph_nodes n WHERE (" + cond + ") AND " + c.graphNodeOnHost("n") + ")"
	if !b {
		return "NOT (" + sql + ")", nil
	}
	return sql, nil
}
