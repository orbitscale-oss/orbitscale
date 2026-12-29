package frameworktraffic

import (
	"bytes"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
)

const pcapSnaplen = 262144

var (
	clientMAC = net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x01}
	serverMAC = net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x02}
)

func globalHeader() []byte {
	var buf bytes.Buffer
	writer := pcapgo.NewWriter(&buf)
	_ = writer.WriteFileHeader(pcapSnaplen, layers.LinkTypeEthernet)
	return buf.Bytes()
}

func buildPCAPFlow(record Record) []byte {
	clientIP := parseIPv4(record.ClientIP, net.IPv4(192, 0, 2, 10))
	serverIP := resolveServerIPv4(record.Host)
	clientPort := syntheticClientPort(record.Timestamp)
	serverPort := parseHostPort(record.Host, record.Scheme)
	if serverPort == 0 {
		serverPort = 80
	}
	requestBytes := rawHTTPRequest(record)
	responseBytes := rawHTTPResponse(record)
	clientSeq := uint32(1000 + len(requestBytes)%1000)
	serverSeq := uint32(5000 + len(responseBytes)%1000)
	var buf bytes.Buffer
	writer := pcapgo.NewWriter(&buf)
	base := record.Timestamp.UTC()
	packetIndex := 0
	writePacket := func(fromClient bool, seq, ack uint32, flags uint8, payload []byte) {
		ts := base.Add(time.Duration(packetIndex) * time.Millisecond)
		packetIndex++
		srcIP, dstIP, srcPort, dstPort := serverIP, clientIP, serverPort, clientPort
		srcMAC, dstMAC := serverMAC, clientMAC
		if fromClient {
			srcIP, dstIP, srcPort, dstPort = clientIP, serverIP, clientPort, serverPort
			srcMAC, dstMAC = clientMAC, serverMAC
		}
		frame := buildTCPFrame(srcMAC, dstMAC, srcIP, dstIP, srcPort, dstPort, seq, ack, flags, payload)
		info := gopacket.CaptureInfo{Timestamp: ts, CaptureLength: len(frame), Length: len(frame)}
		_ = writer.WritePacket(info, frame)
	}
	writePacket(true, clientSeq, 0, 0x02, nil)
	writePacket(false, serverSeq, clientSeq+1, 0x12, nil)
	writePacket(true, clientSeq+1, serverSeq+1, 0x10, nil)
	clientNext := clientSeq + 1
	serverNext := serverSeq + 1
	for _, chunk := range tcpSegments(requestBytes) {
		writePacket(true, clientNext, serverNext, 0x18, chunk)
		clientNext += uint32(len(chunk))
	}
	writePacket(false, serverNext, clientNext, 0x10, nil)
	for _, chunk := range tcpSegments(responseBytes) {
		writePacket(false, serverNext, clientNext, 0x18, chunk)
		serverNext += uint32(len(chunk))
	}
	writePacket(true, clientNext, serverNext, 0x10, nil)
	writePacket(true, clientNext, serverNext, 0x11, nil)
	writePacket(false, serverNext, clientNext+1, 0x11, nil)
	writePacket(true, clientNext+1, serverNext+1, 0x10, nil)
	return buf.Bytes()
}

func buildTCPFrame(srcMAC, dstMAC net.HardwareAddr, srcIP, dstIP net.IP, srcPort, dstPort uint16, seq, ack uint32, flags uint8, payload []byte) []byte {
	ip4 := srcIP.To4()
	dst4 := dstIP.To4()
	if ip4 == nil {
		ip4 = net.IPv4(192, 0, 2, 10).To4()
	}
	if dst4 == nil {
		dst4 = net.IPv4(192, 0, 2, 20).To4()
	}
	eth := &layers.Ethernet{SrcMAC: srcMAC, DstMAC: dstMAC, EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{
		Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolTCP,
		SrcIP: ip4, DstIP: dst4, Flags: layers.IPv4DontFragment,
	}
	tcp := &layers.TCP{
		SrcPort: layers.TCPPort(srcPort), DstPort: layers.TCPPort(dstPort),
		Seq: seq, Ack: ack, SYN: flags&0x02 != 0, ACK: flags&0x10 != 0,
		PSH: flags&0x08 != 0, FIN: flags&0x01 != 0, Window: 65535, DataOffset: 5,
	}
	_ = tcp.SetNetworkLayerForChecksum(ip)
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	if err := gopacket.SerializeLayers(buf, opts, eth, ip, tcp, gopacket.Payload(payload)); err != nil {
		return nil
	}
	return buf.Bytes()
}

func rawHTTPRequest(record Record) []byte {
	path := record.OriginalPath
	if path == "" {
		path = "/"
	}
	method := sanitizeToken(record.Method)
	if method == "" {
		method = http.MethodGet
	}
	target := (&url.URL{Path: path, RawQuery: escapeQuery(record.OriginalQuery)}).RequestURI()
	var out bytes.Buffer
	out.WriteString(method + " " + target + " HTTP/1.1\r\n")
	writeHTTPHeaders(&out, record.RequestHeaders, record.Host, record.RequestBody)
	if record.RequestBody != nil {
		out.Write(record.RequestBody.Raw())
	}
	return out.Bytes()
}

func rawHTTPResponse(record Record) []byte {
	status := record.Status
	if status <= 0 {
		status = http.StatusBadGateway
	}
	statusText := http.StatusText(status)
	if statusText == "" {
		statusText = "Status"
	}
	headers := record.ResponseHeaders
	if record.Error != "" {
		headers = cloneRecordHeaders(headers)
		headers["X-Orbitscale-Proxy-Error"] = []string{"true"}
	}
	var out bytes.Buffer
	out.WriteString("HTTP/1.1 " + itoa(status) + " " + statusText + "\r\n")
	writeHTTPHeaders(&out, headers, "", record.ResponseBody)
	if record.ResponseBody != nil {
		out.Write(record.ResponseBody.Raw())
	}
	return out.Bytes()
}

func writeHTTPHeaders(out *bytes.Buffer, headers Headers, host string, body *Body) {
	skip := map[string]bool{
		"transfer-encoding": true, "connection": true,
		"proxy-connection": true, "proxy-authorization": true, "keep-alive": true,
		"te": true, "trailer": true, "upgrade": true,
	}
	hasHost := false
	hasContentLength := false
	names := make([]string, 0, len(headers))
	for name := range headers {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if skip[strings.ToLower(name)] || !validHeaderName(name) {
			continue
		}
		if strings.EqualFold(name, "Host") {
			hasHost = true
		}
		if strings.EqualFold(name, "Content-Length") {
			hasContentLength = true
		}
		for _, value := range headers[name] {
			out.WriteString(name + ": " + sanitizeHeaderValue(value) + "\r\n")
		}
	}
	if host != "" && !hasHost {
		out.WriteString("Host: " + sanitizeHeaderValue(host) + "\r\n")
	}
	if body != nil {
		if body.Truncated {
			out.WriteString("X-Orbitscale-Capture-Truncated: true\r\n")
		}
		if !hasContentLength && !body.Truncated {
			out.WriteString("Content-Length: " + itoa(len(body.Raw())) + "\r\n")
		}
	}
	out.WriteString("\r\n")
}

func sanitizeToken(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	for _, r := range value {
		if r <= 0x20 || r >= 0x7f || strings.ContainsRune("()<>@,;:\\\"/[]?={}\t", r) {
			return ""
		}
	}
	return value
}

func validHeaderName(name string) bool {
	if name == "" {
		return false
	}
	for _, r := range name {
		if r <= 0x20 || r >= 0x7f || strings.ContainsRune("()<>@,;:\\\"/[]?={}\t", r) {
			return false
		}
	}
	return true
}

func escapeQuery(raw string) string {
	var out strings.Builder
	out.Grow(len(raw))
	for i := 0; i < len(raw); i++ {
		b := raw[i]
		if b <= 0x20 || b >= 0x7f {
			out.WriteString("%" + hexByte(b))
			continue
		}
		out.WriteByte(b)
	}
	return out.String()
}

func sanitizeHeaderValue(value string) string {
	var out strings.Builder
	out.Grow(len(value))
	for i := 0; i < len(value); i++ {
		b := value[i]
		if b < 0x20 || b >= 0x7f {
			out.WriteString("%" + hexByte(b))
			continue
		}
		out.WriteByte(b)
	}
	return out.String()
}

func hexByte(b byte) string {
	const digits = "0123456789ABCDEF"
	return string([]byte{digits[b>>4], digits[b&0xf]})
}

func cloneRecordHeaders(headers Headers) Headers {
	out := make(Headers, len(headers)+1)
	for name, values := range headers {
		out[name] = append([]string(nil), values...)
	}
	return out
}

func tcpSegments(data []byte) [][]byte {
	if len(data) == 0 {
		return nil
	}
	const maxSegment = 1400
	out := make([][]byte, 0, (len(data)+maxSegment-1)/maxSegment)
	for len(data) > 0 {
		n := len(data)
		if n > maxSegment {
			n = maxSegment
		}
		out = append(out, data[:n])
		data = data[n:]
	}
	return out
}

func parseIPv4(raw string, fallback net.IP) net.IP {
	host, _, err := net.SplitHostPort(strings.TrimSpace(raw))
	if err != nil {
		host = strings.TrimSpace(raw)
	}
	if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil && ip.To4() != nil {
		return ip
	}
	return fallback
}

func resolveServerIPv4(host string) net.IP {
	hostOnly := host
	if parsed, _, err := net.SplitHostPort(host); err == nil {
		hostOnly = parsed
	}
	hostOnly = strings.Trim(hostOnly, "[]")
	if ip := net.ParseIP(hostOnly); ip != nil && ip.To4() != nil {
		return ip
	}
	return net.IPv4(192, 0, 2, 20)
}

func syntheticClientPort(ts time.Time) uint16 {
	return uint16(40000 + (ts.UnixNano()/int64(time.Microsecond))%20000)
}

func parseHostPort(host, scheme string) uint16 {
	_, port, err := net.SplitHostPort(host)
	if err == nil {
		var n int
		for _, ch := range port {
			if ch < '0' || ch > '9' {
				return 0
			}
			n = n*10 + int(ch-'0')
		}
		if n > 0 && n <= 65535 {
			return uint16(n)
		}
	}
	if strings.EqualFold(scheme, "https") {
		return 443
	}
	if strings.EqualFold(scheme, "http") {
		return 80
	}
	return 0
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	if n < 0 {
		return "-" + itoa(-n)
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}
