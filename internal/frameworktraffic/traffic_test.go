package frameworktraffic

import (
	"bytes"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
)

func TestStoreWritesPCAPAndListsFiles(t *testing.T) {
	dir := t.TempDir()
	store, err := NewStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	record := Record{
		Timestamp: time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC),
		Framework: "artex", Method: http.MethodPost, Scheme: "https",
		Host: "app.example.test:443", OriginalPath: "/api/login", OriginalQuery: "x=1",
		RequestHeaders: Headers{
			"User-Agent": {"artex-enrich/1.0"}, "Authorization": {"Bearer secret"},
			"Content-Type": {"text/plain"},
		},
		RequestBody:     EncodeBody([]byte("hello"), 5, 0, false),
		Status:          http.StatusOK,
		ResponseHeaders: Headers{"Content-Type": {"text/plain"}},
		ResponseBody:    EncodeBody([]byte("world"), 5, 0, false),
		DurationMS:      15,
	}
	if err := store.Write(record); err != nil {
		t.Fatal(err)
	}
	if err := store.Write(record); err != nil {
		t.Fatal(err)
	}
	files, err := ListFiles(dir, Filter{Framework: "artex"})
	if err != nil || len(files) != 1 || files[0].Filename != "traffic-artex-2026-12-24.pcap" {
		t.Fatalf("files=%+v err=%v", files, err)
	}
	path, err := ResolveFile(dir, files[0].Filename)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) < 24 || raw[0] != 0xd4 || raw[1] != 0xc3 || raw[2] != 0xb2 || raw[3] != 0xa1 {
		t.Fatalf("bad pcap header: %x", raw[:min(4, len(raw))])
	}
	text := string(raw)
	for _, want := range []string{"POST /api/login?x=1 HTTP/1.1", "User-Agent: artex-enrich/1.0", "hello", "HTTP/1.1 200 OK", "world"} {
		if !strings.Contains(text, want) {
			t.Fatalf("pcap missing %q", want)
		}
	}
	if strings.Count(text, "POST /api/login?x=1 HTTP/1.1") != 2 {
		t.Fatal("second transaction was not appended to the same pcap")
	}
	if _, err := ResolveFile(dir, "../traffic-artex-2026-12-24.pcap"); err == nil {
		t.Fatal("path traversal was accepted")
	}
	if _, err := ResolveFile(dir, "not-a-pcap.txt"); err == nil {
		t.Fatal("non-pcap filename was accepted")
	}
	if files, err := ListFiles(filepath.Join(dir, "missing"), Filter{}); err != nil || len(files) != 0 {
		t.Fatalf("missing dir=%+v err=%v", files, err)
	}
}

func TestEncodeBodyTruncation(t *testing.T) {
	body := EncodeBody([]byte("abcdef"), 10, 3, true)
	if body == nil || body.Size != 10 || !body.Truncated || body.Data != "abc" || body.Encoding != "utf8" {
		t.Fatalf("body=%+v", body)
	}
	binary := EncodeBody([]byte{0xff, 0xfe}, 2, 0, false)
	if binary == nil || binary.Encoding != "base64" || binary.Data == "" {
		t.Fatalf("binary=%+v", binary)
	}
	if EncodeBody(nil, 0, 0, false) != nil {
		t.Fatal("empty body should be nil")
	}
}

func TestPCAPHTTPSPortAndTruncationMarker(t *testing.T) {
	dir := t.TempDir()
	store, err := NewStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Write(Record{
		Timestamp: time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC),
		Framework: "strix", Method: http.MethodGet, Scheme: "https",
		Host: "app.example.test:443", OriginalPath: "/", Status: 200,
		ResponseHeaders: Headers{"Content-Length": {"10"}},
		ResponseBody:    EncodeBody([]byte("0123456789"), 10, 4, true),
	}); err != nil {
		t.Fatal(err)
	}
	files, err := ListFiles(dir, Filter{})
	if err != nil || len(files) != 1 {
		t.Fatalf("files=%+v err=%v", files, err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, files[0].Filename))
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	if !strings.Contains(text, "X-Orbitscale-Capture-Truncated: true") || !strings.Contains(text, "Content-Length: 10") {
		t.Fatalf("truncation metadata missing")
	}
	reader, err := pcapgo.NewReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	packetData, _, err := reader.ReadPacketData()
	if err != nil {
		t.Fatal(err)
	}
	for {
		packet := gopacket.NewPacket(packetData, layers.LinkTypeEthernet, gopacket.Default)
		if tcp, ok := packet.Layer(layers.LayerTypeTCP).(*layers.TCP); ok && tcp.DstPort == 443 {
			return
		}
		packetData, _, err = reader.ReadPacketData()
		if err != nil {
			t.Fatal("no packet with destination port 443 in PCAP")
		}
	}
}

func TestPCAPSanitizesQueryAndHeaderControls(t *testing.T) {
	dir := t.TempDir()
	store, err := NewStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Write(Record{
		Timestamp: time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC),
		Framework: "strix", Method: http.MethodGet, Scheme: "https",
		Host: "app.example.test", OriginalPath: "/", OriginalQuery: "a=1\r\nX-Injected: yes",
		RequestHeaders: Headers{"X-Test": {"a\x01b\x7fc\x1bd"}},
		Status:         200,
	}); err != nil {
		t.Fatal(err)
	}
	files, err := ListFiles(dir, Filter{})
	if err != nil || len(files) != 1 {
		t.Fatalf("files=%+v err=%v", files, err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, files[0].Filename))
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	if strings.Contains(text, "\r\nX-Injected: yes") {
		t.Fatal("CRLF injected from query into PCAP")
	}
	if !strings.Contains(text, "a=1%0D%0AX-Injected:%20yes") {
		t.Fatal("query control bytes were not escaped")
	}
	if !strings.Contains(text, "X-Test: a%01b%7Fc%1Bd") {
		t.Fatal("header control bytes were not escaped")
	}
}
