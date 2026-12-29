package validation

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"time"
)

// Egress modes.
const (
	EgressDenyAll   = "deny_all"
	EgressAllowlist = "allowlist"
)

// Limits are hard resource ceilings for one sandbox.
type Limits struct {
	CPU      float64       `json:"cpu"`
	MemoryMB int           `json:"memory_mb"`
	PIDs     int           `json:"pids"`
	DiskMB   int           `json:"disk_mb"`
	Timeout  time.Duration `json:"timeout"`
}

// DefaultLimits are conservative ceilings for an offensive validation run.
func DefaultLimits() Limits {
	return Limits{CPU: 1, MemoryMB: 1024, PIDs: 256, DiskMB: 256, Timeout: 15 * time.Minute}
}

// MaxLimits is the absolute maximum a deployment will accept.
func MaxLimits() Limits {
	return Limits{CPU: 8, MemoryMB: 8192, PIDs: 1024, DiskMB: 4096, Timeout: 2 * time.Hour}
}

func (l Limits) Validate() error {
	max := MaxLimits()
	if l.CPU <= 0 || l.CPU > max.CPU {
		return fmt.Errorf("%w: cpu must be in (0,%g]", ErrSandboxPolicy, max.CPU)
	}
	if l.MemoryMB < 64 || l.MemoryMB > max.MemoryMB {
		return fmt.Errorf("%w: memory must be in [64,%d] MB", ErrSandboxPolicy, max.MemoryMB)
	}
	if l.PIDs < 16 || l.PIDs > max.PIDs {
		return fmt.Errorf("%w: pids must be in [16,%d]", ErrSandboxPolicy, max.PIDs)
	}
	if l.DiskMB < 16 || l.DiskMB > max.DiskMB {
		return fmt.Errorf("%w: disk must be in [16,%d] MB", ErrSandboxPolicy, max.DiskMB)
	}
	if l.Timeout <= 0 || l.Timeout > max.Timeout {
		return fmt.Errorf("%w: timeout must be in (0,%s]", ErrSandboxPolicy, max.Timeout)
	}
	return nil
}

// EgressPolicy is the sandbox network contract. An empty allowlist means deny
// all egress; there is no implicit internet access.
type EgressPolicy struct {
	Mode      string   `json:"mode"`
	Allowlist []string `json:"allowlist,omitempty"`
	ProxyURL  string   `json:"proxy_url,omitempty"`
}

// Allows reports whether a host is covered by the policy.
func (e EgressPolicy) Allows(host string) bool {
	if e.Mode == EgressDenyAll || len(e.Allowlist) == 0 {
		return false
	}
	for _, allowed := range e.Allowlist {
		if egressMatches(host, allowed) {
			return true
		}
	}
	return false
}

// Mount is a filesystem mount. The harness currently rejects all mounts; the
// type exists so a future read-only artifact mount can be added deliberately.
type Mount struct {
	Source   string `json:"source"`
	Target   string `json:"target"`
	ReadOnly bool   `json:"read_only"`
}

// SandboxSpec is everything a backend needs to launch one ephemeral workload.
// It contains no Orbitscale control-plane credentials by construction.
type SandboxSpec struct {
	RunID                   string            `json:"run_id"`
	Image                   string            `json:"image"`
	Command                 []string          `json:"command,omitempty"`
	Stdin                   []byte            `json:"-"`
	Env                     map[string]string `json:"env,omitempty"`
	Limits                  Limits            `json:"limits"`
	Egress                  EgressPolicy      `json:"egress"`
	Ephemeral               bool              `json:"ephemeral"`
	NoControlPlane          bool              `json:"no_control_plane"`
	NoPersistentCredentials bool              `json:"no_persistent_credentials"`
	ControlPlaneHosts       []string          `json:"control_plane_hosts,omitempty"`
	Mounts                  []Mount           `json:"mounts,omitempty"`
	Labels                  map[string]string `json:"labels,omitempty"`
}

// SandboxOutput is the deterministic result of one workload.
type SandboxOutput struct {
	SandboxID   string    `json:"sandbox_id"`
	ExitCode    int       `json:"exit_code"`
	Stdout      string    `json:"stdout"`
	Stderr      string    `json:"stderr"`
	StartedAt   time.Time `json:"started_at"`
	CompletedAt time.Time `json:"completed_at"`
	DryRun      bool      `json:"dry_run"`
	Egress      []string  `json:"egress,omitempty"`
}

// Sandbox is the ephemeral execution abstraction. Implementations must enforce
// the spec or fail closed; they must never silently grant network or disk.
type Sandbox interface {
	Run(ctx context.Context, spec SandboxSpec) (*SandboxOutput, error)
	Kill(ctx context.Context, sandboxID string) error
}

var secretEnvMarkers = []string{
	"PASSWORD", "PASSWD", "SECRET", "TOKEN", "API_KEY", "APIKEY", "CREDENTIAL",
	"PRIVATE_KEY", "AWS_", "GCP_", "GOOGLE_", "AZURE_", "KUBECONFIG", "DATABASE_URL",
	"DSN", "ORBITSCALE_API_KEY", "ORBITSCALE_BOOTSTRAP_KEY",
}

// ValidateSandboxSpec fails closed on any unsafe configuration.
func ValidateSandboxSpec(spec SandboxSpec) error {
	if strings.TrimSpace(spec.Image) == "" {
		return fmt.Errorf("%w: image is required", ErrSandboxPolicy)
	}
	if !spec.Ephemeral {
		return fmt.Errorf("%w: sandbox must be ephemeral", ErrSandboxPolicy)
	}
	if !spec.NoControlPlane {
		return fmt.Errorf("%w: control-plane access must be disabled", ErrSandboxPolicy)
	}
	if !spec.NoPersistentCredentials {
		return fmt.Errorf("%w: persistent credentials must be disabled", ErrSandboxPolicy)
	}
	if err := spec.Limits.Validate(); err != nil {
		return err
	}
	if len(spec.Mounts) > 0 {
		return fmt.Errorf("%w: filesystem mounts are not permitted", ErrSandboxPolicy)
	}
	seen := map[string]bool{}
	for k := range spec.Env {
		key := strings.ToUpper(strings.TrimSpace(k))
		if key == "" || seen[key] {
			return fmt.Errorf("%w: duplicate or empty environment key", ErrSandboxPolicy)
		}
		seen[key] = true
		for _, marker := range secretEnvMarkers {
			if strings.Contains(key, marker) {
				return fmt.Errorf("%w: environment key %q looks like a credential", ErrCredentialExposure, k)
			}
		}
	}
	mode := spec.Egress.Mode
	if mode == "" {
		mode = EgressDenyAll
	}
	switch mode {
	case EgressDenyAll:
		if len(spec.Egress.Allowlist) > 0 {
			return fmt.Errorf("%w: deny_all cannot carry an allowlist", ErrSandboxPolicy)
		}
	case EgressAllowlist:
		if len(spec.Egress.Allowlist) == 0 {
			return fmt.Errorf("%w: allowlist mode needs at least one destination", ErrSandboxPolicy)
		}
	default:
		return fmt.Errorf("%w: unknown egress mode %q", ErrSandboxPolicy, mode)
	}
	hosts := append([]string{}, spec.ControlPlaneHosts...)
	for _, raw := range spec.Egress.Allowlist {
		if strings.TrimSpace(raw) == "*" {
			return fmt.Errorf("%w: wildcard egress is forbidden", ErrSandboxPolicy)
		}
		host, err := normalizeHost(raw)
		if err != nil {
			return fmt.Errorf("%w: %w", ErrSandboxPolicy, err)
		}
		if IsControlPlaneHost(host, hosts) {
			return fmt.Errorf("%w: %s", ErrControlPlaneAccess, host)
		}
	}
	if spec.Egress.ProxyURL != "" {
		host, err := normalizeHost(spec.Egress.ProxyURL)
		if err != nil {
			return fmt.Errorf("%w: invalid proxy URL", ErrSandboxPolicy)
		}
		if IsControlPlaneHost(host, hosts) {
			return fmt.Errorf("%w: proxy points at the control plane", ErrControlPlaneAccess)
		}
	}
	return nil
}

// DryRunSandbox is the local no-op backend. It validates the spec and returns a
// deterministic "no traffic was generated" output. Tests and the CLI use it.
type DryRunSandbox struct {
	mu      sync.Mutex
	killAll bool
	killed  map[string]bool
	calls   []SandboxSpec
}

// NewDryRunSandbox creates a local dry-run backend.
func NewDryRunSandbox() *DryRunSandbox {
	return &DryRunSandbox{killed: map[string]bool{}}
}

// Run validates and records the spec without executing anything.
func (s *DryRunSandbox) Run(ctx context.Context, spec SandboxSpec) (*SandboxOutput, error) {
	if err := ValidateSandboxSpec(spec); err != nil {
		return nil, err
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	default:
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	id := strings.TrimSpace(spec.RunID)
	if id == "" {
		id = "run"
	}
	sandboxID := "dryrun-" + sanitizeName(id)
	if s.killAll || s.killed[sandboxID] || s.killed[spec.RunID] {
		return nil, ErrSandboxKilled
	}
	s.calls = append(s.calls, spec)
	now := time.Now().UTC()
	return &SandboxOutput{
		SandboxID:   sandboxID,
		ExitCode:    0,
		StartedAt:   now,
		CompletedAt: now,
		DryRun:      true,
		Egress:      append([]string{}, spec.Egress.Allowlist...),
	}, nil
}

// Kill simulates the emergency stop for one sandbox. An empty id kills every
// sandbox, which is what the global kill switch does.
func (s *DryRunSandbox) Kill(_ context.Context, sandboxID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if strings.TrimSpace(sandboxID) == "" {
		s.killAll = true
		return nil
	}
	s.killed[sandboxID] = true
	return nil
}

// Reset clears the kill flags and call log.
func (s *DryRunSandbox) Reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.killAll = false
	s.killed = map[string]bool{}
	s.calls = nil
}

// Calls returns copies of the specs seen by the sandbox.
func (s *DryRunSandbox) Calls() []SandboxSpec {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]SandboxSpec(nil), s.calls...)
}

// CommandRunner is injectable so Docker argument construction is testable
// without a Docker daemon.
type CommandRunner func(ctx context.Context, stdin []byte, name string, args ...string) (stdout, stderr []byte, err error)

// DockerSandbox is an optional real container backend. It is not used unless a
// deployment opts in. It never exposes the host network by default.
type DockerSandbox struct {
	Bin    string
	Runner CommandRunner
}

// NewDockerSandbox creates a Docker-backed sandbox.
func NewDockerSandbox(bin string) *DockerSandbox {
	if strings.TrimSpace(bin) == "" {
		bin = "docker"
	}
	return &DockerSandbox{Bin: bin, Runner: defaultCommandRunner}
}

// Run launches one ephemeral container with no capabilities, a read-only root,
// resource limits, and deny-all networking unless an explicit proxy is set.
func (d *DockerSandbox) Run(ctx context.Context, spec SandboxSpec) (*SandboxOutput, error) {
	args, err := d.dockerArgs(spec)
	if err != nil {
		return nil, err
	}
	started := time.Now().UTC()
	runCtx, cancel := context.WithTimeout(ctx, spec.Limits.Timeout)
	defer cancel()
	stdout, stderr, runErr := d.runner()(runCtx, spec.Stdin, d.bin(), args...)
	out := &SandboxOutput{
		SandboxID:   dockerName(spec.RunID),
		Stdout:      string(stdout),
		Stderr:      string(stderr),
		StartedAt:   started,
		CompletedAt: time.Now().UTC(),
		Egress:      append([]string{}, spec.Egress.Allowlist...),
	}
	if runErr != nil {
		if runCtx.Err() != nil {
			_ = d.Kill(context.Background(), spec.RunID)
		}
		if exitErr, ok := errors.AsType[*exec.ExitError](runErr); ok {
			out.ExitCode = exitErr.ExitCode()
			return out, fmt.Errorf("%w: container exited %d: %s", ErrSandboxPolicy, out.ExitCode, strings.TrimSpace(out.Stderr))
		}
		return out, fmt.Errorf("%w: launch container: %w", ErrSandboxPolicy, runErr)
	}
	return out, nil
}

// Kill force-removes a container. The argument may be a run id or a container
// name; both map to the same deterministic name.
func (d *DockerSandbox) Kill(ctx context.Context, sandboxID string) error {
	if strings.TrimSpace(sandboxID) == "" {
		return nil
	}
	name := sanitizeName(sandboxID)
	if !strings.HasPrefix(name, "orbitscale-validation-") {
		name = dockerName(sandboxID)
	}
	killCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	_, stderr, err := d.runner()(killCtx, nil, d.bin(), "rm", "-f", name)
	if err != nil {
		return fmt.Errorf("kill sandbox %s: %w: %s", name, err, strings.TrimSpace(string(stderr)))
	}
	return nil
}

func (d *DockerSandbox) bin() string {
	if strings.TrimSpace(d.Bin) == "" {
		return "docker"
	}
	return d.Bin
}

func (d *DockerSandbox) runner() CommandRunner {
	if d.Runner != nil {
		return d.Runner
	}
	return defaultCommandRunner
}

func (d *DockerSandbox) dockerArgs(spec SandboxSpec) ([]string, error) {
	if err := ValidateSandboxSpec(spec); err != nil {
		return nil, err
	}
	if spec.Egress.Mode == EgressAllowlist && strings.TrimSpace(spec.Egress.ProxyURL) == "" {
		return nil, fmt.Errorf("%w: docker backend needs a network proxy for an egress allowlist", ErrSandboxPolicy)
	}
	name := dockerName(spec.RunID)
	args := []string{
		"run", "--rm", "--name", name,
		"--label", "orbitscale.validation=true",
		"--label", "orbitscale.validation.run=" + sanitizeName(spec.RunID),
		"--read-only",
		"--cap-drop=ALL",
		"--security-opt=no-new-privileges",
		"--user", "65534:65534",
		"--ipc=none",
		fmt.Sprintf("--pids-limit=%d", spec.Limits.PIDs),
		fmt.Sprintf("--memory=%dm", spec.Limits.MemoryMB),
		fmt.Sprintf("--memory-swap=%dm", spec.Limits.MemoryMB),
		fmt.Sprintf("--cpus=%g", spec.Limits.CPU),
		"--ulimit", "nofile=256:256",
		"--ulimit", fmt.Sprintf("nproc=%d:%d", spec.Limits.PIDs, spec.Limits.PIDs),
		"--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=64m",
		"--stop-timeout", "5",
	}
	switch spec.Egress.Mode {
	case EgressAllowlist:
		args = append(args, "--network", "bridge")
	default:
		args = append(args, "--network", "none")
	}
	env := make([]string, 0, len(spec.Env)+4)
	for k, v := range spec.Env {
		env = append(env, k+"="+v)
	}
	if spec.Egress.ProxyURL != "" {
		env = append(env,
			"HTTP_PROXY="+spec.Egress.ProxyURL,
			"HTTPS_PROXY="+spec.Egress.ProxyURL,
			"ALL_PROXY="+spec.Egress.ProxyURL,
			"NO_PROXY=",
		)
	}
	slices.Sort(env)
	for _, e := range env {
		args = append(args, "--env", e)
	}
	args = append(args, spec.Image)
	args = append(args, spec.Command...)
	return args, nil
}

const maxSandboxOutputBytes = 16 << 20

type limitedBuffer struct {
	buf bytes.Buffer
	max int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	origLen := len(p)
	if remaining := l.max - l.buf.Len(); remaining > 0 {
		if len(p) > remaining {
			p = p[:remaining]
		}
		_, _ = l.buf.Write(p)
	}
	return origLen, nil
}

func (l *limitedBuffer) Bytes() []byte { return l.buf.Bytes() }

func defaultCommandRunner(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, []byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdin = bytes.NewReader(stdin)
	stdout := &limitedBuffer{max: maxSandboxOutputBytes}
	stderr := &limitedBuffer{max: maxSandboxOutputBytes}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	err := cmd.Run()
	return stdout.Bytes(), stderr.Bytes(), err
}

func dockerName(runID string) string {
	return "orbitscale-validation-" + sanitizeName(runID)
}

func sanitizeName(v string) string {
	v = strings.ToLower(strings.TrimSpace(v))
	var b strings.Builder
	for _, r := range v {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			b.WriteRune(r)
		}
	}
	out := strings.Trim(b.String(), "-_.")
	if len(out) > 48 {
		out = out[:48]
	}
	if out == "" {
		out = "run"
	}
	return out
}
