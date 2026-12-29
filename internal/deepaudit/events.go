package deepaudit

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

const (
	// MaxTaskEventLimit is the upstream DeepAudit /events/list page ceiling.
	MaxTaskEventLimit = 1000
	// DefaultTaskEventLimit mirrors the upstream /events/list default.
	DefaultTaskEventLimit = 500
)

type taskEventQuery struct {
	after    int
	hasAfter bool
	before   *int
	limit    int
	hasLimit bool
	offset   int
}

func parseTaskEventQuery(query url.Values) taskEventQuery {
	q := taskEventQuery{limit: DefaultTaskEventLimit}
	if n, ok := firstQueryInt(query, "after_sequence", "after"); ok {
		q.hasAfter = true
		if n > 0 {
			q.after = n
		}
	}
	if n, ok := firstQueryInt(query, "before_sequence", "before"); ok && n > 0 {
		q.before = new(n)
	}
	if n, ok := firstQueryInt(query, "limit"); ok {
		q.hasLimit = true
		if n < 1 {
			n = 1
		}
		if n > 10000 {
			n = 10000
		}
		q.limit = n
	}
	if n, ok := firstQueryInt(query, "offset", "skip"); ok && n > 0 {
		if n > 100000 {
			n = 100000
		}
		q.offset = n
	}
	return q
}

func firstQueryInt(values url.Values, keys ...string) (int, bool) {
	if values == nil {
		return 0, false
	}
	for _, key := range keys {
		valuesForKey, ok := values[key]
		if !ok || len(valuesForKey) == 0 {
			continue
		}
		raw := strings.TrimSpace(valuesForKey[0])
		if raw == "" {
			continue
		}
		n, err := strconv.Atoi(raw)
		if err != nil {
			return 0, false
		}
		return n, true
	}
	return 0, false
}

func (q taskEventQuery) singleValues() url.Values {
	values := url.Values{}
	if q.hasAfter {
		values.Set("after_sequence", strconv.Itoa(q.after))
	}
	if q.before != nil {
		values.Set("before_sequence", strconv.Itoa(*q.before))
	}
	if q.hasLimit {
		limit := q.limit
		if limit > MaxTaskEventLimit {
			limit = MaxTaskEventLimit
		}
		if limit < 1 {
			limit = 1
		}
		values.Set("limit", strconv.Itoa(limit))
	}
	return values
}

func (q taskEventQuery) forwardValues(after, limit int) url.Values {
	values := url.Values{}
	if q.hasAfter || after > 0 {
		values.Set("after_sequence", strconv.Itoa(after))
	}
	if limit < 1 {
		limit = 1
	}
	if limit > MaxTaskEventLimit {
		limit = MaxTaskEventLimit
	}
	values.Set("limit", strconv.Itoa(limit))
	return values
}

func (q taskEventQuery) backwardValues(before, limit int) url.Values {
	values := url.Values{}
	values.Set("before_sequence", strconv.Itoa(before))
	if limit < 1 {
		limit = 1
	}
	if limit > MaxTaskEventLimit {
		limit = MaxTaskEventLimit
	}
	values.Set("limit", strconv.Itoa(limit))
	return values
}

func taskEventRows(v any) []any {
	switch typed := v.(type) {
	case []any:
		return typed
	case map[string]any:
		for _, key := range []string{"events", "items", "data"} {
			if nested, ok := typed[key]; ok {
				return taskEventRows(nested)
			}
		}
	}
	return nil
}

func taskEventKey(row any) string {
	if mapped, ok := row.(map[string]any); ok {
		if id, ok := mapped["id"]; ok && id != nil {
			if text := strings.TrimSpace(fmt.Sprint(id)); text != "" && text != "<nil>" {
				return "id:" + text
			}
		}
	}
	if raw, err := json.Marshal(row); err == nil {
		return "json:" + string(raw)
	}
	return fmt.Sprintf("%v", row)
}

func sequenceBounds(rows []any) (minSeq int, maxSeq int, hasSeq bool) {
	for _, row := range rows {
		mapped, ok := row.(map[string]any)
		if !ok {
			continue
		}
		value, ok := mapped["sequence"]
		if !ok {
			continue
		}
		var seq int
		switch typed := value.(type) {
		case float64:
			seq = int(typed)
		case int:
			seq = typed
		case int64:
			seq = int(typed)
		case json.Number:
			parsed, err := typed.Int64()
			if err != nil {
				continue
			}
			seq = int(parsed)
		default:
			continue
		}
		if !hasSeq {
			minSeq, maxSeq, hasSeq = seq, seq, true
			continue
		}
		if seq < minSeq {
			minSeq = seq
		}
		if seq > maxSeq {
			maxSeq = seq
		}
	}
	return minSeq, maxSeq, hasSeq
}

func (c *Client) listTaskEventsSingle(ctx context.Context, id string, values url.Values) (any, error) {
	return c.doJSON(ctx, "GET", taskPath(id, "/events/list"), values, nil)
}

func (c *Client) listTaskEventsForward(ctx context.Context, id string, q taskEventQuery) ([]any, error) {
	target := q.offset + q.limit
	if target < 1 {
		target = 1
	}
	all := make([]any, 0)
	seen := map[string]struct{}{}
	after := q.after

	for len(all) < target {
		limit := MaxTaskEventLimit
		pageRaw, err := c.listTaskEventsSingle(ctx, id, q.forwardValues(after, limit))
		if err != nil {
			return nil, err
		}
		pageRows := taskEventRows(pageRaw)
		if len(pageRows) == 0 {
			break
		}
		added := 0
		for _, row := range pageRows {
			key := taskEventKey(row)
			if _, exists := seen[key]; exists {
				continue
			}
			seen[key] = struct{}{}
			all = append(all, row)
			added++
		}
		if added == 0 || len(pageRows) < limit || len(all) >= target {
			break
		}
		_, maxSeq, hasSeq := sequenceBounds(pageRows)
		if !hasSeq {
			break
		}
		nextAfter := maxSeq
		if nextAfter > 0 {
			// Include the boundary sequence again so duplicate sequence rows
			// are not dropped when a page ends inside a tie. Dedupe by id.
			nextAfter--
		}
		if nextAfter == after {
			break
		}
		after = nextAfter
	}

	if q.offset >= len(all) {
		return []any{}, nil
	}
	end := q.offset + q.limit
	if end > len(all) {
		end = len(all)
	}
	return all[q.offset:end], nil
}

func (c *Client) listTaskEventsBackward(ctx context.Context, id string, q taskEventQuery) ([]any, error) {
	target := q.limit
	if target < 1 {
		target = 1
	}
	all := make([]any, 0)
	seen := map[string]struct{}{}
	before := 1
	if q.before != nil && *q.before > 0 {
		before = *q.before
	}

	for len(all) < target {
		pageRaw, err := c.listTaskEventsSingle(ctx, id, q.backwardValues(before, MaxTaskEventLimit))
		if err != nil {
			return nil, err
		}
		pageRows := taskEventRows(pageRaw)
		if len(pageRows) == 0 {
			break
		}
		older := make([]any, 0, len(pageRows))
		added := 0
		for _, row := range pageRows {
			key := taskEventKey(row)
			if _, exists := seen[key]; exists {
				continue
			}
			seen[key] = struct{}{}
			older = append(older, row)
			added++
		}
		if added > 0 {
			for _, row := range slices.Backward(older) {
				all = append(all, row)
			}
		}
		if added == 0 || len(pageRows) < MaxTaskEventLimit || len(all) >= target {
			break
		}
		minSeq, _, hasSeq := sequenceBounds(pageRows)
		if !hasSeq {
			break
		}
		nextBefore := minSeq
		if nextBefore > 0 {
			// Include the boundary sequence again to avoid dropping ties.
			nextBefore++
		}
		if nextBefore >= before {
			break
		}
		before = nextBefore
	}

	slices.Reverse(all)
	if len(all) > target {
		all = all[len(all)-target:]
	}
	return all, nil
}

// ListTaskEvents lists upstream task events. Query aliases after/before are
// mapped to after_sequence/before_sequence, limit is clamped to the upstream
// ceiling per request, and larger requested limits are paged without dropping
// boundary events.
func (c *Client) ListTaskEvents(ctx context.Context, id string, query url.Values) (any, error) {
	q := parseTaskEventQuery(query)
	if q.limit <= MaxTaskEventLimit && q.offset == 0 {
		return c.listTaskEventsSingle(ctx, id, q.singleValues())
	}
	if q.before != nil && q.after == 0 {
		return c.listTaskEventsBackward(ctx, id, q)
	}
	target := q.offset + q.limit
	if target <= MaxTaskEventLimit {
		pageRaw, err := c.listTaskEventsSingle(ctx, id, q.forwardValues(q.after, target))
		if err != nil {
			return nil, err
		}
		rows := taskEventRows(pageRaw)
		if q.offset >= len(rows) {
			return []any{}, nil
		}
		end := q.offset + q.limit
		if end > len(rows) {
			end = len(rows)
		}
		return rows[q.offset:end], nil
	}
	return c.listTaskEventsForward(ctx, id, q)
}
