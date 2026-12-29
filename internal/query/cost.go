package query

import "strings"

// Cost estimates the work implied by a query. It is deliberately simple and
// deterministic: each predicate, negation, disjunction, and free-text term has
// a small cost. The API uses it to reject pathological queries before they
// reach Postgres, then enforces a statement timeout as a second line of
// defense.
func Cost(q string) (int, error) {
	node, err := Parse(q)
	if err != nil {
		return 0, err
	}
	return NodeCost(node), nil
}

// NodeCost returns the estimated cost of a parsed query.
func NodeCost(node Node) int {
	switch n := node.(type) {
	case nil, *All:
		return 0
	case *Free:
		// Free text scans search text/trigram indexes and is the most
		// expensive predicate class.
		return 3
	case *Term:
		if n.Field != nil && strings.HasPrefix(n.Field.Name, "path.") {
			switch n.Field.Name {
			case "path.from", "path.to", "path.via", "path.depth", "path.hops":
				return 40
			}
		}
		if strings.ContainsAny(n.Value, "*?") {
			return 2
		}
		return 1
	case *Not:
		return 1 + NodeCost(n.Child)
	case *And:
		return NodeCost(n.Left) + NodeCost(n.Right)
	case *Or:
		// An OR can force the planner to combine multiple index scans.
		return 2 + NodeCost(n.Left) + NodeCost(n.Right)
	default:
		return 1
	}
}
