package ingest

import (
	"strings"
	"testing"
)

const sampleNmap = `<?xml version="1.0"?>
<nmaprun scanner="nmap" start="1700000000" startstr="x">
  <host starttime="1700000001" endtime="1700000002">
    <status state="up" reason="syn-ack"/>
    <address addr="192.0.2.5" addrtype="ipv4"/>
    <hostnames><hostname name="web.example.com" type="PTR"/></hostnames>
    <ports>
      <port protocol="tcp" portid="443">
        <state state="open" reason="syn-ack"/>
        <service name="https" product="nginx" version="1.25.3" tunnel="ssl" conf="10">
          <cpe>cpe:/a:nginx:nginx:1.25.3</cpe>
        </service>
        <script id="ssl-cert" output="subject=CN=web.example.com"/>
      </port>
      <port protocol="tcp" portid="22">
        <state state="closed" reason="reset"/>
      </port>
    </ports>
    <os><osmatch name="Linux 5.0" accuracy="95"/></os>
  </host>
</nmaprun>`

func TestNmap(t *testing.T) {
	hosts, err := Nmap(strings.NewReader(sampleNmap), "nmap")
	if err != nil {
		t.Fatal(err)
	}
	if len(hosts) != 1 {
		t.Fatalf("hosts = %d", len(hosts))
	}
	h := hosts[0]
	if h.IP != "192.0.2.5" || h.OS != "Linux 5.0" || len(h.Hostnames) != 1 {
		t.Fatalf("host: %+v", h)
	}
	if len(h.Services) != 1 {
		t.Fatalf("services: %+v", h.Services)
	}
	s := h.Services[0]
	if s.Port != 443 || s.Protocol != "https" || s.Product != "nginx" || s.Version != "1.25.3" {
		t.Fatalf("service: %+v", s)
	}
	if s.TLS == nil || s.CPE == "" || len(s.Scripts) != 1 {
		t.Fatalf("details: %+v", s)
	}
	if h.FirstSeen.IsZero() || h.LastSeen.IsZero() {
		t.Fatalf("times: %+v", h)
	}
}

func TestNmapInvalid(t *testing.T) {
	if _, err := Nmap(strings.NewReader("<nmaprun>"), "nmap"); err == nil {
		t.Fatal("expected parse error")
	}
}

func TestJSONL(t *testing.T) {
	hosts, err := JSONL(strings.NewReader(`
{"ip":"192.0.2.7","services":[{"port":80,"protocol":"http"}]}
`), "jsonl")
	if err != nil {
		t.Fatal(err)
	}
	if len(hosts) != 1 || hosts[0].Services[0].Source != "jsonl" {
		t.Fatalf("hosts: %+v", hosts)
	}
}
