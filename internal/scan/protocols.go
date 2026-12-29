package scan

import (
	"net"
	"time"

	"github.com/orbitscale-oss/orbitscale/internal/model"
)

// probeRDP performs the initial X.224 connection request. It is read-only and
// only classifies the endpoint; it does not authenticate or negotiate a session.
func (s *Scanner) probeRDP(conn net.Conn, svc *model.Service, timeout time.Duration) bool {
	_ = conn.SetDeadline(time.Now().Add(timeout))
	req := []byte{0x03, 0x00, 0x00, 0x13, 0x0e, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x08, 0x00, 0x03, 0x00, 0x00, 0x00}
	if _, err := conn.Write(req); err != nil {
		return false
	}
	buf := make([]byte, 64)
	n, err := conn.Read(buf)
	if n >= 12 && buf[0] == 0x03 && buf[1] == 0x00 {
		svc.Protocol = "rdp"
		svc.Product = "Microsoft RDP"
		svc.Confidence = max(svc.Confidence, 85)
		if svc.Extra == nil {
			svc.Extra = map[string]any{}
		}
		svc.Extra["rdp_negotiation"] = int(buf[11])
		return true
	}
	_ = err
	return false
}

// probeMQTT sends a minimal MQTT 3.1.1 CONNECT and reads CONNACK.
func (s *Scanner) probeMQTT(conn net.Conn, svc *model.Service, timeout time.Duration) bool {
	_ = conn.SetDeadline(time.Now().Add(timeout))
	req := []byte{
		0x10, 0x0c, 0x00, 0x04, 'M', 'Q', 'T', 'T', 0x04, 0x02, 0x00, 0x3c, 0x00, 0x00,
	}
	if _, err := conn.Write(req); err != nil {
		return false
	}
	buf := make([]byte, 8)
	n, err := conn.Read(buf)
	if n >= 4 && buf[0] == 0x20 {
		svc.Protocol = "mqtt"
		svc.Product = "MQTT"
		svc.Version = "3.1.1"
		svc.Confidence = max(svc.Confidence, 80)
		if svc.Extra == nil {
			svc.Extra = map[string]any{}
		}
		svc.Extra["mqtt_connack"] = int(buf[3])
		return true
	}
	_ = err
	return false
}
