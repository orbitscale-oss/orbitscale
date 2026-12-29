// Package discovery runs stateless port discovery and returns open ports for
// the stateful deep-probe stage.
package discovery

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// OpenPorts maps IP -> open TCP ports.
type OpenPorts map[string][]int

// Masscan wraps the masscan binary. Masscan requires raw-socket privileges
// (root or CAP_NET_RAW) and an egress route that supports SYN scanning.
type Masscan struct {
	Binary string
	Rate   int
	Wait   time.Duration
}

func NewMasscan(binary string, rate int, wait time.Duration) *Masscan {
	if binary == "" {
		binary = "masscan"
	}
	if rate <= 0 {
		rate = 1000
	}
	if wait <= 0 {
		wait = 3 * time.Second
	}
	return &Masscan{Binary: binary, Rate: rate, Wait: wait}
}

// Scan discovers open ports. It writes a temporary target list so large chunks
// do not exceed command-line limits.
func (m *Masscan) Scan(ctx context.Context, targets []string, ports []int) (OpenPorts, error) {
	if len(targets) == 0 {
		return OpenPorts{}, nil
	}
	if len(ports) == 0 {
		return nil, fmt.Errorf("masscan: no ports")
	}
	if _, err := exec.LookPath(m.Binary); err != nil {
		return nil, fmt.Errorf("masscan binary %q not found: %w", m.Binary, err)
	}
	cleanTargets := make([]string, 0, len(targets))
	for _, raw := range targets {
		t := strings.TrimSpace(raw)
		if t == "" {
			continue
		}
		if addr, err := netip.ParseAddr(t); err == nil {
			cleanTargets = append(cleanTargets, addr.Unmap().String())
			continue
		}
		if prefix, err := netip.ParsePrefix(t); err == nil {
			cleanTargets = append(cleanTargets, prefix.Masked().String())
			continue
		}
		return nil, fmt.Errorf("masscan: invalid target %q (must be an IP address or CIDR)", t)
	}
	if len(cleanTargets) == 0 {
		return nil, fmt.Errorf("masscan: no valid targets")
	}
	dir, err := os.MkdirTemp("", "orbitscale-masscan-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	targetFile := dir + "/targets.txt"
	outFile := dir + "/out.json"
	if err := os.WriteFile(targetFile, []byte(strings.Join(cleanTargets, "\n")+"\n"), 0o600); err != nil {
		return nil, err
	}
	portList := make([]string, 0, len(ports))
	for _, p := range ports {
		if p > 0 && p <= 65535 {
			portList = append(portList, strconv.Itoa(p))
		}
	}
	if len(portList) == 0 {
		return nil, fmt.Errorf("masscan: no valid ports")
	}
	args := []string{
		"-iL", targetFile,
		"-p", strings.Join(portList, ","),
		"--rate", strconv.Itoa(m.Rate),
		"--wait", strconv.Itoa(int(m.Wait.Seconds())),
		"-oJ", outFile,
	}
	cmd := exec.CommandContext(ctx, m.Binary, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.WaitDelay = 5 * time.Second
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		if err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL); errors.Is(err, syscall.ESRCH) {
			return os.ErrProcessDone
		} else {
			return err
		}
	}
	var stderr strings.Builder
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("masscan: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	f, err := os.Open(outFile)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return ParseJSONLines(f)
}

// ParseJSONLines parses masscan's JSON output. It tolerates status/log lines.
func ParseJSONLines(r io.Reader) (OpenPorts, error) {
	out := OpenPorts{}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 8*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || !strings.HasPrefix(line, "{") {
			continue
		}
		var rec struct {
			IP    string `json:"ip"`
			Ports []struct {
				Port   int    `json:"port"`
				Proto  string `json:"proto"`
				Status string `json:"status"`
			} `json:"ports"`
		}
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			continue
		}
		if rec.IP == "" {
			continue
		}
		for _, p := range rec.Ports {
			if p.Port <= 0 || p.Port > 65535 {
				continue
			}
			if p.Status != "" && p.Status != "open" {
				continue
			}
			if p.Proto != "" && p.Proto != "tcp" {
				continue
			}
			out[rec.IP] = append(out[rec.IP], p.Port)
		}
	}
	for ip, ports := range out {
		sort.Ints(ports)
		out[ip] = dedupeInts(ports)
	}
	return out, sc.Err()
}

func dedupeInts(in []int) []int {
	if len(in) < 2 {
		return in
	}
	out := in[:1]
	for _, v := range in[1:] {
		if v != out[len(out)-1] {
			out = append(out, v)
		}
	}
	return out
}
