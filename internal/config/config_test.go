package config

import "testing"

func TestNeutralProviderDefaults(t *testing.T) {
	keys := []string{
		"ORBITSCALE_PENTAGI_TASK_MODEL",
		"ORBITSCALE_PENTAGI_TASK_FALLBACK_MODEL", "ORBITSCALE_SHANNON_AI_BASE_URL",
		"ORBITSCALE_SHANNON_MODEL", "ORBITSCALE_SHANNON_FALLBACK_MODEL",
		"ORBITSCALE_DEEPSEC_AI_BASE_URL", "ORBITSCALE_DEEPSEC_MODEL",
		"ORBITSCALE_DEEPAUDIT_MODEL", "ORBITSCALE_DEEPAUDIT_LLM_BASE_URL",
		"ORBITSCALE_METIS_BASE_URL", "ORBITSCALE_METIS_MODEL",
		"ORBITSCALE_CHAIN_AI_BASE_URL", "ORBITSCALE_CHAIN_MODEL",
		"ORBITSCALE_DEEPSEC_THINKING_LEVEL",
	}
	for _, key := range keys {
		t.Setenv(key, "")
	}
	cfg := Load()
	checks := map[string][2]string{
		"pentagi":       {cfg.PentagiModel, "gpt-4o-mini"},
		"shannon base":  {cfg.ShannonBaseURL, "https://api.openai.com/v1"},
		"shannon model": {cfg.ShannonModel, "openai:gpt-4o-mini"},
		"deepsec base":  {cfg.DeepsecBaseURL, "https://api.openai.com/v1"},
		"deepsec model": {cfg.DeepsecModel, "openai/gpt-4o-mini"},
		"deepaudit":     {cfg.DeepauditLLMBaseURL, "https://api.openai.com/v1"},
		"metis base":    {cfg.MetisBaseURL, "https://api.openai.com/v1"},
		"metis model":   {cfg.MetisModel, "gpt-4o-mini"},
		"chain base":    {cfg.ChainBaseURL, "https://api.openai.com/v1"},
		"chain model":   {cfg.ChainModel, "openai/gpt-4o-mini"},
	}
	for name, pair := range checks {
		if pair[0] != pair[1] {
			t.Fatalf("%s default=%q want %q", name, pair[0], pair[1])
		}
	}
	if cfg.DeepsecThinkingLevel != "high" {
		t.Fatalf("deepsec thinking=%q", cfg.DeepsecThinkingLevel)
	}
}

func TestProviderEnvOverridesRemainSupported(t *testing.T) {
	t.Setenv("ORBITSCALE_SHANNON_AI_BASE_URL", "https://llm.example.test/v1")
	t.Setenv("ORBITSCALE_SHANNON_MODEL", "acme:model-x")
	t.Setenv("ORBITSCALE_DEEPSEC_AI_BASE_URL", "https://llm.example.test/v1")
	t.Setenv("ORBITSCALE_DEEPSEC_MODEL", "acme/model-x")
	cfg := Load()
	if cfg.ShannonBaseURL != "https://llm.example.test/v1" ||
		cfg.ShannonModel != "acme:model-x" {
		t.Fatalf("shannon override lost: %+v", cfg)
	}
	if cfg.DeepsecBaseURL != "https://llm.example.test/v1" ||
		cfg.DeepsecModel != "acme/model-x" {
		t.Fatalf("deepsec override lost: %+v", cfg)
	}
}

func TestFrameworkEgressInterfaceConfig(t *testing.T) {
	t.Setenv("ORBITSCALE_FRAMEWORK_EGRESS_INTERFACE", "")
	if cfg := Load(); cfg.FrameworkEgressInterface != "" {
		t.Fatalf("default interface=%q", cfg.FrameworkEgressInterface)
	}
	t.Setenv("ORBITSCALE_FRAMEWORK_EGRESS_INTERFACE", "wg-custom")
	if cfg := Load(); cfg.FrameworkEgressInterface != "wg-custom" {
		t.Fatalf("configured interface=%q", cfg.FrameworkEgressInterface)
	}
	deferred := Config{ShannonModel: "openai:gpt-4o-mini"}.WithDefaults()
	if deferred.ShannonBaseURL != "https://api.openai.com/v1" || deferred.ShannonFallbackModel != "openai:gpt-4o-mini" {
		t.Fatalf("shannon defaults=%+v", deferred)
	}
}

func TestFrameworkEvasionConfig(t *testing.T) {
	t.Setenv("ORBITSCALE_FRAMEWORK_EVASION", "")
	t.Setenv("ORBITSCALE_FRAMEWORK_NOISE_FILTER", "")
	if cfg := Load(); !cfg.FrameworkEvasion {
		t.Fatal("framework evasion should default to enabled")
	}
	if cfg := Load(); !cfg.FrameworkNoiseFilter {
		t.Fatal("framework noise filter should default to enabled")
	}
	t.Setenv("ORBITSCALE_FRAMEWORK_EVASION", "false")
	t.Setenv("ORBITSCALE_FRAMEWORK_NOISE_FILTER", "false")
	if cfg := Load(); cfg.FrameworkEvasion {
		t.Fatal("framework evasion should honor explicit false")
	}
	if cfg := Load(); cfg.FrameworkNoiseFilter {
		t.Fatal("framework noise filter should honor explicit false")
	}
}

func TestFrameworkProxyConfig(t *testing.T) {
	t.Setenv("ORBITSCALE_FRAMEWORK_PROXY_URL", "http://127.0.0.1:8890")
	t.Setenv("ORBITSCALE_FRAMEWORK_PROXY_CA", "/etc/orbitscale/proxy-ca.pem")
	t.Setenv("ORBITSCALE_FRAMEWORK_TRAFFIC_DIR", "/tmp/framework-traffic")
	cfg := Load()
	if cfg.FrameworkProxyURL != "http://127.0.0.1:8890" || cfg.FrameworkProxyCA != "/etc/orbitscale/proxy-ca.pem" || cfg.FrameworkTrafficDir != "/tmp/framework-traffic" {
		t.Fatalf("framework proxy config=%+v", cfg)
	}
}
