package main

import (
	"context"
	"flag"
	"log/slog"
	"os"
	"strconv"
	"strings"

	"github.com/orbitscale-oss/orbitscale/internal/evasion"
	"github.com/orbitscale-oss/orbitscale/internal/frameworktraffic"
)

func cmdFrameworkProxy(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("framework-proxy", flag.ContinueOnError)
	listen := fs.String("listen", envOrDefault("ORBITSCALE_FRAMEWORK_PROXY_LISTEN", "127.0.0.1:8890"), "proxy listen address")
	caDir := fs.String("ca-dir", envOrDefault("ORBITSCALE_FRAMEWORK_PROXY_CA_DIR", "/var/lib/orbitscale/framework-proxy"), "directory for the public MITM CA certificate")
	userAgent := fs.String("user-agent", os.Getenv("ORBITSCALE_FRAMEWORK_PROXY_USER_AGENT"), "optional target User-Agent override; empty strips framework labels and leaves the Go default")
	insecureUpstream := fs.Bool("insecure-upstream", envBoolDefault("ORBITSCALE_FRAMEWORK_PROXY_INSECURE_UPSTREAM", false), "skip TLS verification to target servers")
	trafficDir := fs.String("traffic-dir", envOrDefault("ORBITSCALE_FRAMEWORK_TRAFFIC_DIR", "/var/lib/orbitscale/framework-traffic"), "directory for per-framework daily PCAP files")
	record := fs.Bool("record", envBoolDefault("ORBITSCALE_FRAMEWORK_PROXY_RECORD", true), "write captured traffic to PCAP files")
	maxBody := fs.Int64("max-body-bytes", envInt64Default("ORBITSCALE_FRAMEWORK_PROXY_MAX_BODY_BYTES", frameworktraffic.DefaultMaxBodyBytes), "maximum request or response body bytes captured per transaction; 0 uses the 4 MiB default")
	tag := fs.String("tag", os.Getenv("ORBITSCALE_FRAMEWORK_PROXY_TAG"), "fallback framework label when the request has no framework marker or proxy-auth label")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if !*record {
		*trafficDir = ""
	}
	proxy, err := evasion.NewProxy(evasion.ProxyConfig{
		Listen: *listen, CADir: *caDir, UserAgent: *userAgent,
		InsecureUpstream: *insecureUpstream, Logger: slog.Default(),
		TrafficDir: *trafficDir, MaxBodyBytes: *maxBody, Tag: *tag,
	})
	if err != nil {
		return err
	}
	slog.Info("framework proxy CA ready", "path", proxy.CAFile(), "traffic_dir", *trafficDir)
	return proxy.Serve(ctx)
}

func envOrDefault(name, def string) string {
	if value := strings.TrimSpace(os.Getenv(name)); value != "" {
		return value
	}
	return def
}

func envBoolDefault(name string, def bool) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(name))) {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	}
	return def
}

func envInt64Default(name string, def int64) int64 {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return def
	}
	value, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return def
	}
	return value
}
