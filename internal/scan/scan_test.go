package scan

import (
	"testing"

	"github.com/orbitscale-oss/orbitscale/internal/model"
)

func TestMMH3Reference(t *testing.T) {
	// Reference values generated with Python mmh3.hash(base64.encodebytes(data)).
	cases := []struct {
		data []byte
		want int32
	}{
		{[]byte(""), 0},
		{[]byte("hello orbitscale"), 1235816706},
		{[]byte("\x89PNG\r\n\x1a\nhello orbitscale"), 64772355},
	}
	for _, c := range cases {
		if got := shodanFaviconHash(c.data); got != c.want {
			t.Fatalf("hash(%q) = %d, want %d", c.data, got, c.want)
		}
	}
}

func TestBannerFingerprints(t *testing.T) {
	svc := &model.Service{}
	applyBannerFingerprint(svc, []byte("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n"))
	if svc.Protocol != "ssh" || svc.Product != "OpenSSH" || svc.Version != "9.6p1" {
		t.Fatalf("ssh fingerprint: %+v", svc)
	}
	if svc.SSH == nil || svc.SSH.OS == "" {
		t.Fatalf("ssh details missing: %+v", svc.SSH)
	}
	svc = &model.Service{}
	applyBannerFingerprint(svc, []byte("220 (vsFTPd 3.0.5)\r\n"))
	if svc.Protocol != "ftp" || svc.Product != "vsftpd" || svc.Version != "3.0.5" {
		t.Fatalf("ftp fingerprint: %+v", svc)
	}
	svc = &model.Service{}
	applyBannerFingerprint(svc, []byte("220 mail.example.com ESMTP Postfix\r\n"))
	if svc.Protocol != "smtp" || svc.Product != "Postfix" {
		t.Fatalf("smtp fingerprint: %+v", svc)
	}
}

func TestParseProduct(t *testing.T) {
	p, v := parseProduct("nginx/1.24.0")
	if p != "nginx" || v != "1.24.0" {
		t.Fatalf("got %q %q", p, v)
	}
	p, v = parseProduct("Apache/2.4.58 (Ubuntu)")
	if p != "Apache" || v != "2.4.58" {
		t.Fatalf("got %q %q", p, v)
	}
	p, _ = parseProduct("SimpleHTTP/0.6 Python/3.12.3")
	if p != "SimpleHTTP" {
		t.Fatalf("got %q", p)
	}
}

func TestSanitizeText(t *testing.T) {
	got := sanitizeText([]byte("hello\x00\nworld\t!\xff"), 100)
	if got != "hello world !\uFFFD" {
		t.Fatalf("got %q", got)
	}
}
