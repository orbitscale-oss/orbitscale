// Package frameworktraffic writes captured framework target traffic as
// standard libpcap files that open in Wireshark and other packet tools.
package frameworktraffic

import (
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	DefaultMaxBodyBytes = 4 << 20
	defaultFileMode     = 0o600
	defaultDirMode      = 0o700
)

// Body is a captured request or response body.
type Body struct {
	Encoding  string `json:"encoding"`
	Data      string `json:"data,omitempty"`
	Size      int64  `json:"size"`
	Truncated bool   `json:"truncated,omitempty"`
}

// Raw decodes the captured body bytes for PCAP payload generation.
func (b *Body) Raw() []byte {
	if b == nil || b.Data == "" {
		return nil
	}
	if b.Encoding == "base64" {
		raw, err := base64.StdEncoding.DecodeString(b.Data)
		if err == nil {
			return raw
		}
	}
	return []byte(b.Data)
}

// Headers is an HTTP header map used while building packet payloads.
type Headers map[string][]string

// Record is one proxied HTTP transaction used to build a synthetic TCP flow.
type Record struct {
	ID                      string
	Timestamp               time.Time
	Framework               string
	TaskTag                 string
	ClientIP                string
	Method                  string
	Scheme                  string
	Host                    string
	OriginalPath            string
	OriginalQuery           string
	Path                    string
	Rewritten               bool
	RequestHeaders          Headers
	SanitizedRequestHeaders Headers
	RequestBody             *Body
	Status                  int
	ResponseHeaders         Headers
	ResponseBody            *Body
	DurationMS              int64
	Error                   string
}

// Filter narrows PCAP file listings.
type Filter struct {
	Framework string
	Date      string
}

type FileInfo struct {
	Filename  string    `json:"filename"`
	Framework string    `json:"framework"`
	Date      string    `json:"date"`
	Size      int64     `json:"size"`
	Modified  time.Time `json:"modified"`
}

// Store appends captured transactions to per-framework daily PCAP files.
type Store struct {
	dir string
	mu  sync.Mutex
}

// NewStore creates or opens a traffic directory.
func NewStore(dir string) (*Store, error) {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return nil, errors.New("framework traffic directory is required")
	}
	if err := os.MkdirAll(dir, defaultDirMode); err != nil {
		return nil, fmt.Errorf("create framework traffic directory: %w", err)
	}
	_ = os.Chmod(dir, defaultDirMode)
	return &Store{dir: dir}, nil
}

// Dir returns the configured traffic directory.
func (s *Store) Dir() string {
	if s == nil {
		return ""
	}
	return s.dir
}

// Write appends one transaction's synthetic TCP flow to the matching PCAP.
func (s *Store) Write(record Record) error {
	if s == nil {
		return nil
	}
	if record.Timestamp.IsZero() {
		record.Timestamp = time.Now().UTC()
	}
	framework := safeFilenamePart(record.Framework)
	if framework == "" {
		framework = "framework"
	}
	name := "traffic-" + framework + "-" + record.Timestamp.UTC().Format("2006-01-02") + ".pcap"
	path := filepath.Join(s.dir, name)
	packets := buildPCAPFlow(record)
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_APPEND, defaultFileMode)
	if err != nil {
		return fmt.Errorf("open framework traffic pcap: %w", err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return fmt.Errorf("stat framework traffic pcap: %w", err)
	}
	if info.Size() == 0 {
		if _, err := f.Write(globalHeader()); err != nil {
			return fmt.Errorf("write pcap header: %w", err)
		}
	}
	if _, err := f.Write(packets); err != nil {
		return fmt.Errorf("write pcap packets: %w", err)
	}
	return nil
}

// ListFiles returns stored PCAP files newest first.
func ListFiles(dir string, filter Filter) ([]FileInfo, error) {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return nil, nil
	}
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return []FileInfo{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read framework traffic directory: %w", err)
	}
	out := make([]FileInfo, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".pcap") {
			continue
		}
		framework, date, ok := parseFilename(entry.Name())
		if !ok {
			continue
		}
		if filter.Framework != "" && !strings.EqualFold(filter.Framework, framework) {
			continue
		}
		if filter.Date != "" && filter.Date != date {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			continue
		}
		out = append(out, FileInfo{
			Filename: entry.Name(), Framework: framework, Date: date,
			Size: info.Size(), Modified: info.ModTime().UTC(),
		})
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Date == out[j].Date {
			if out[i].Framework == out[j].Framework {
				return out[i].Filename > out[j].Filename
			}
			return out[i].Framework > out[j].Framework
		}
		return out[i].Date > out[j].Date
	})
	return out, nil
}

// ResolveFile validates a requested PCAP filename and returns its path.
func ResolveFile(dir, name string) (string, error) {
	dir = strings.TrimSpace(dir)
	name = strings.TrimSpace(name)
	if dir == "" || name == "" || filepath.Base(name) != name || !strings.HasSuffix(name, ".pcap") {
		return "", os.ErrNotExist
	}
	if _, _, ok := parseFilename(name); !ok {
		return "", os.ErrNotExist
	}
	path := filepath.Join(dir, name)
	info, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", os.ErrNotExist
	}
	return path, nil
}

func parseFilename(name string) (string, string, bool) {
	if !strings.HasPrefix(name, "traffic-") || !strings.HasSuffix(name, ".pcap") {
		return "", "", false
	}
	body := strings.TrimSuffix(strings.TrimPrefix(name, "traffic-"), ".pcap")
	if len(body) < 12 {
		return "", "", false
	}
	dateStart := len(body) - len("2006-01-02")
	if dateStart <= 1 || body[dateStart-1] != '-' {
		return "", "", false
	}
	framework := body[:dateStart-1]
	date := body[dateStart:]
	if framework == "" {
		return "", "", false
	}
	if _, err := time.Parse("2006-01-02", date); err != nil {
		return "", "", false
	}
	return framework, date, true
}

func safeFilenamePart(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	var out strings.Builder
	for _, r := range value {
		if out.Len() >= 64 {
			break
		}
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-', r == '_':
			out.WriteRune(r)
		}
	}
	return out.String()
}

// EncodeBody captures bytes up to maxBytes. A maxBytes <= 0 captures the full
// provided slice. size is the full body size observed before truncation.
func EncodeBody(data []byte, size int64, maxBytes int64, truncated bool) *Body {
	if size <= 0 && len(data) == 0 && !truncated {
		return nil
	}
	if maxBytes > 0 && int64(len(data)) > maxBytes {
		data = data[:maxBytes]
		truncated = true
	}
	body := &Body{Size: size, Truncated: truncated}
	if len(data) == 0 {
		return body
	}
	if utf8.Valid(data) {
		body.Encoding = "utf8"
		body.Data = string(data)
	} else {
		body.Encoding = "base64"
		body.Data = base64.StdEncoding.EncodeToString(data)
	}
	return body
}
