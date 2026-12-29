package api

import (
	"testing"

	"github.com/orbitscale-oss/orbitscale/internal/store"
)

func TestSummarizeStrixUsage(t *testing.T) {
	rows := []store.StrixUsage{
		{Model: "deepseek-v4.1-flash-1017", Provider: "openai", Requests: 2, InputTokens: 100, OutputTokens: 20, CacheReadTokens: 50, TotalTokens: 120, CostUSD: 0.01},
		{Model: "glm-5.3", Provider: "openai", Requests: 1, InputTokens: 80, OutputTokens: 10, TotalTokens: 90, CostUSD: 0.02},
	}
	got := summarizeStrixUsage(rows)
	if got["tasks"] != 2 || got["requests"].(int64) != 3 || got["total_tokens"].(int64) != 210 {
		t.Fatalf("summary=%v", got)
	}
	if len(got["by_model"].([]map[string]any)) != 2 {
		t.Fatalf("by_model=%v", got["by_model"])
	}
}
