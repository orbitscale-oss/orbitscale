package scan

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/orbitscale-oss/orbitscale/internal/model"
)

var (
	sshRE   = regexp.MustCompile(`^SSH-([0-9.]+)-(\S+?)(?:\s+(.*))?$`)
	ftpRE   = regexp.MustCompile(`(?i)^220[ -].*?(vsftpd|proftpd|filezilla|pure-ftpd|microsoft ftp|wu-ftpd)\s*([0-9][0-9a-z.\-]*)?`)
	smtpRE  = regexp.MustCompile(`(?i)^220[ -].*?(postfix|exim|sendmail|microsoft|mailenable|haraka)\s*([0-9][0-9a-z.\-]*)?`)
	mysqlRE = regexp.MustCompile(`([0-9]+\.[0-9]+\.[0-9]+[0-9A-Za-z.\-]*)`)
	redisRE = regexp.MustCompile(`(?i)^(-NOAUTH|-ERR|\+PONG|# Server|redis_version)`)
	vncRE   = regexp.MustCompile(`^RFB ([0-9]+\.[0-9]+)`)
	memcRE  = regexp.MustCompile(`^VERSION (.+)$`)
	prodRE  = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9_.\-]*)/([^\s;]+)`)
)

// sanitizeText makes a banner safe for JSON, SQL text and terminals.
func sanitizeText(b []byte, maxLen int) string {
	b = trimToUTF8(b, maxLen*4)
	s := strings.ToValidUTF8(string(b), "\uFFFD")
	var out strings.Builder
	lastSpace := false
	for _, r := range s {
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			if !lastSpace {
				out.WriteByte(' ')
				lastSpace = true
			}
		case r < 0x20 || r == 0x7f:
			// drop other control characters
		default:
			if r == ' ' {
				if lastSpace {
					continue
				}
				lastSpace = true
			} else {
				lastSpace = false
			}
			out.WriteRune(r)
		}
		if out.Len() >= maxLen {
			break
		}
	}
	return strings.TrimSpace(out.String())
}

func trimToUTF8(b []byte, max int) []byte {
	if len(b) <= max {
		return b
	}
	b = b[:max]
	for len(b) > 0 && !utf8.Valid(b) {
		b = b[:len(b)-1]
	}
	return b
}

func bannerHash(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func setBanner(svc *model.Service, raw []byte) {
	svc.Banner = sanitizeText(raw, 4096)
	svc.BannerHash = bannerHash(raw)
	if len(raw) > 4096 {
		svc.BannerBase64 = ""
	}
}

// applyBannerFingerprint detects common text protocols from the first bytes.
// It intentionally stays conservative: a wrong product is worse than none.
func applyBannerFingerprint(svc *model.Service, raw []byte) {
	text := sanitizeText(raw, 2048)
	if text == "" {
		return
	}
	if strings.HasPrefix(text, "HTTP/") {
		return
	}
	if m := sshRE.FindStringSubmatch(text); m != nil {
		software := m[2]
		product, version := software, ""
		if i := strings.LastIndexByte(software, '_'); i > 0 {
			product, version = software[:i], software[i+1:]
		}
		svc.Protocol = "ssh"
		svc.Product = product
		svc.Version = version
		svc.SSH = &model.SSH{Banner: text, Product: product, Version: version, OS: strings.TrimSpace(m[3])}
		svc.Confidence = 95
		return
	}
	if m := ftpRE.FindStringSubmatch(text); m != nil {
		svc.Protocol = "ftp"
		svc.Product = canonicalProduct(m[1])
		svc.Version = strings.TrimSpace(m[2])
		svc.Confidence = 85
		return
	}
	if m := smtpRE.FindStringSubmatch(text); m != nil {
		svc.Protocol = "smtp"
		svc.Product = canonicalProduct(m[1])
		svc.Version = strings.TrimSpace(m[2])
		svc.Confidence = 80
		return
	}
	if strings.HasPrefix(text, "+OK") {
		svc.Protocol = "pop3"
		if strings.Contains(strings.ToLower(text), "dovecot") {
			svc.Product = "Dovecot"
			svc.Confidence = 75
		}
		return
	}
	if strings.HasPrefix(text, "* OK") {
		svc.Protocol = "imap"
		if strings.Contains(strings.ToLower(text), "dovecot") {
			svc.Product = "Dovecot"
			svc.Confidence = 75
		}
		return
	}
	if m := vncRE.FindStringSubmatch(text); m != nil {
		svc.Protocol = "vnc"
		svc.Product = "VNC"
		svc.Version = m[1]
		svc.Confidence = 90
		return
	}
	if m := memcRE.FindStringSubmatch(text); m != nil {
		svc.Protocol = "memcached"
		svc.Product = "memcached"
		svc.Version = strings.TrimSpace(m[1])
		svc.Confidence = 90
		return
	}
	if redisRE.MatchString(text) {
		svc.Protocol = "redis"
		svc.Product = "Redis"
		svc.Confidence = 75
		return
	}
	lower := strings.ToLower(text)
	if strings.Contains(lower, "mysql_native_password") || strings.Contains(lower, "mariadb") {
		svc.Protocol = "mysql"
		if strings.Contains(lower, "mariadb") {
			svc.Product = "MariaDB"
		} else {
			svc.Product = "MySQL"
		}
		if m := mysqlRE.FindStringSubmatch(text); m != nil {
			svc.Version = m[1]
		}
		svc.Confidence = 85
		return
	}
	if strings.HasPrefix(text, "RTSP/") {
		svc.Protocol = "rtsp"
		svc.Confidence = 70
		return
	}
	if strings.HasPrefix(text, "AMQP") {
		svc.Protocol = "amqp"
		svc.Confidence = 70
		return
	}
}

var canonical = map[string]string{
	"vsftpd":        "vsftpd",
	"proftpd":       "ProFTPD",
	"filezilla":     "FileZilla",
	"pure-ftpd":     "Pure-FTPd",
	"microsoft ftp": "Microsoft FTP",
	"wu-ftpd":       "WU-FTPD",
	"postfix":       "Postfix",
	"exim":          "Exim",
	"sendmail":      "Sendmail",
	"microsoft":     "Microsoft",
	"mailenable":    "MailEnable",
	"haraka":        "Haraka",
	"apache":        "Apache",
	"nginx":         "nginx",
	"microsoft-iis": "Microsoft-IIS",
	"caddy":         "Caddy",
	"openresty":     "OpenResty",
	"litespeed":     "LiteSpeed",
	"lighttpd":      "lighttpd",
	"gunicorn":      "gunicorn",
	"jetty":         "Jetty",
	"kestrel":       "Kestrel",
	"cloudflare":    "cloudflare",
	"tomcat":        "Tomcat",
	"python":        "Python",
	"werkzeug":      "Werkzeug",
	"express":       "Express",
	"simplehttp":    "SimpleHTTP",
}

func canonicalProduct(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if c, ok := canonical[s]; ok {
		return c
	}
	if s == "" {
		return ""
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// applyHTTPProduct pulls vendor/version hints out of response headers.
func applyHTTPProduct(svc *model.Service, server, poweredBy string) {
	if p, v := parseProduct(server); p != "" {
		svc.Product, svc.Version = p, v
		svc.Confidence = max(svc.Confidence, 85)
		return
	}
	if p, v := parseProduct(poweredBy); p != "" {
		svc.Product, svc.Version = p, v
		svc.Confidence = max(svc.Confidence, 70)
	}
}

func parseProduct(v string) (string, string) {
	v = strings.TrimSpace(v)
	if v == "" {
		return "", ""
	}
	if m := prodRE.FindStringSubmatch(v); m != nil {
		return canonicalProduct(m[1]), strings.TrimSpace(m[2])
	}
	return canonicalProduct(v), ""
}

func protocolForPort(port int) string {
	switch port {
	case 80, 8000, 8008, 8080, 8081, 8888, 3000, 5000, 9000, 9090, 9200, 5601, 5984, 2375:
		return "http"
	case 443, 8443, 9443, 10443, 2053, 2083, 2087, 2096, 8843, 6443, 10250:
		return "https"
	}
	return ""
}
