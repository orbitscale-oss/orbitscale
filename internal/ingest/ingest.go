// Package ingest converts external scanner output into Orbitscale's host model.
package ingest

import (
	"bufio"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/orbitscale-oss/orbitscale/internal/model"
)

type nmapRun struct {
	XMLName  xml.Name   `xml:"nmaprun"`
	Scanner  string     `xml:"scanner,attr"`
	Args     string     `xml:"args,attr"`
	Start    int64      `xml:"start,attr"`
	StartStr string     `xml:"startstr,attr"`
	Hosts    []nmapHost `xml:"host"`
	RunStats struct {
		Finished struct {
			Time int64 `xml:"time,attr"`
		} `xml:"finished"`
	} `xml:"runstats"`
}

type nmapHost struct {
	Status struct {
		State  string `xml:"state,attr"`
		Reason string `xml:"reason,attr"`
	} `xml:"status"`
	Addresses []struct {
		Addr     string `xml:"addr,attr"`
		AddrType string `xml:"addrtype,attr"`
		Vendor   string `xml:"vendor,attr"`
	} `xml:"address"`
	Hostnames []struct {
		Name string `xml:"name,attr"`
		Type string `xml:"type,attr"`
	} `xml:"hostnames>hostname"`
	Ports []struct {
		Protocol string `xml:"protocol,attr"`
		PortID   int    `xml:"portid,attr"`
		State    struct {
			State  string `xml:"state,attr"`
			Reason string `xml:"reason,attr"`
		} `xml:"state"`
		Service struct {
			Name       string   `xml:"name,attr"`
			Product    string   `xml:"product,attr"`
			Version    string   `xml:"version,attr"`
			ExtraInfo  string   `xml:"extrainfo,attr"`
			OSType     string   `xml:"ostype,attr"`
			DeviceType string   `xml:"devicetype,attr"`
			Tunnel     string   `xml:"tunnel,attr"`
			Method     string   `xml:"method,attr"`
			Conf       int      `xml:"conf,attr"`
			CPEs       []string `xml:"cpe"`
		} `xml:"service"`
		Scripts []struct {
			ID     string `xml:"id,attr"`
			Output string `xml:"output,attr"`
			Elems  []struct {
				Key   string `xml:"key,attr"`
				Value string `xml:",chardata"`
			} `xml:"elem"`
		} `xml:"script"`
	} `xml:"ports>port"`
	OS struct {
		Matches []struct {
			Name     string `xml:"name,attr"`
			Accuracy int    `xml:"accuracy,attr"`
			Classes  []struct {
				OSFamily string `xml:"osfamily,attr"`
				OSGen    string `xml:"osgen,attr"`
				Vendor   string `xml:"vendor,attr"`
			} `xml:"osclass"`
		} `xml:"osmatch"`
	} `xml:"os"`
	StartTime int64 `xml:"starttime,attr"`
	EndTime   int64 `xml:"endtime,attr"`
}

// Nmap parses Nmap/Masscan XML output. Only open ports are stored.
func Nmap(r io.Reader, source string) ([]model.Host, error) {
	var run nmapRun
	dec := xml.NewDecoder(r)
	dec.Strict = false
	if err := dec.Decode(&run); err != nil {
		return nil, fmt.Errorf("parse nmap xml: %w", err)
	}
	if source == "" {
		source = "nmap"
		if strings.Contains(strings.ToLower(run.Scanner), "masscan") {
			source = "masscan"
		}
	}
	runStart := time.Unix(run.Start, 0).UTC()
	if run.Start == 0 {
		runStart = time.Now().UTC()
	}
	var out []model.Host
	for _, nh := range run.Hosts {
		if nh.Status.State == "down" {
			continue
		}
		ip := ""
		for _, a := range nh.Addresses {
			if a.AddrType == "ipv4" || a.AddrType == "ipv6" {
				ip = a.Addr
				break
			}
		}
		if ip == "" {
			continue
		}
		start := runStart
		end := runStart
		if nh.StartTime > 0 {
			start = time.Unix(nh.StartTime, 0).UTC()
		}
		if nh.EndTime > 0 {
			end = time.Unix(nh.EndTime, 0).UTC()
		}
		if run.RunStats.Finished.Time > 0 {
			end = time.Unix(run.RunStats.Finished.Time, 0).UTC()
		}
		h := model.Host{IP: ip, FirstSeen: start, LastSeen: end, Services: []model.Service{}}
		for _, hn := range nh.Hostnames {
			if hn.Name != "" {
				h.Hostnames = append(h.Hostnames, hn.Name)
			}
		}
		if len(nh.OS.Matches) > 0 {
			h.OS = nh.OS.Matches[0].Name
			if h.OS == "" && len(nh.OS.Matches[0].Classes) > 0 {
				h.OS = nh.OS.Matches[0].Classes[0].OSFamily
			}
		}
		extra := map[string]any{}
		if nh.Status.Reason != "" {
			extra["state_reason"] = nh.Status.Reason
		}
		for _, p := range nh.Ports {
			if p.State.State != "open" {
				continue
			}
			svc := model.Service{
				Port: p.PortID, Transport: strings.ToLower(p.Protocol), State: "open",
				Protocol: strings.ToLower(p.Service.Name), Product: p.Service.Product,
				Version: p.Service.Version, Source: source, Confidence: p.Service.Conf,
				FirstSeen: start, LastSeen: end,
			}
			if svc.Transport == "" {
				svc.Transport = "tcp"
			}
			if len(p.Service.CPEs) > 0 {
				svc.CPE = strings.Join(p.Service.CPEs, " ")
			}
			if p.Service.Tunnel == "ssl" && svc.Protocol != "" {
				svc.TLS = &model.TLS{}
				if svc.Protocol == "http" {
					svc.Protocol = "https"
				}
			}
			if p.Service.Conf == 0 && p.Service.Product != "" {
				svc.Confidence = 70
			}
			svcExtra := map[string]any{}
			for k, v := range map[string]string{
				"reason": p.State.Reason, "extrainfo": p.Service.ExtraInfo,
				"ostype": p.Service.OSType, "devicetype": p.Service.DeviceType,
				"method": p.Service.Method, "service_name": p.Service.Name,
			} {
				if v != "" {
					svcExtra[k] = v
				}
			}
			if svc.Protocol == "ssh" && p.Service.Product != "" {
				svc.SSH = &model.SSH{Product: p.Service.Product, Version: p.Service.Version, OS: p.Service.OSType}
			}
			for _, sc := range p.Scripts {
				script := model.Script{ID: sc.ID, Output: sc.Output}
				if len(sc.Elems) > 0 {
					script.Data = map[string]any{}
					for _, e := range sc.Elems {
						script.Data[e.Key] = strings.TrimSpace(e.Value)
					}
				}
				svc.Scripts = append(svc.Scripts, script)
			}
			if len(svcExtra) > 0 {
				svc.Extra = svcExtra
			}
			h.Services = append(h.Services, svc)
		}
		if len(extra) > 0 {
			h.Extra = extra
		}
		out = append(out, h)
	}
	return out, nil
}

// JSONL parses newline-delimited host objects. Blank lines and lines starting
// with # are ignored.
func JSONL(r io.Reader, source string) ([]model.Host, error) {
	if source == "" {
		source = "jsonl"
	}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 8*1024*1024)
	var out []model.Host
	line := 0
	for sc.Scan() {
		line++
		raw := strings.TrimSpace(sc.Text())
		if raw == "" || strings.HasPrefix(raw, "#") {
			continue
		}
		var h model.Host
		if err := json.Unmarshal([]byte(raw), &h); err != nil {
			return nil, fmt.Errorf("line %d: %w", line, err)
		}
		if h.IP == "" {
			return nil, fmt.Errorf("line %d: missing ip", line)
		}
		for i := range h.Services {
			if h.Services[i].Source == "" {
				h.Services[i].Source = source
			}
		}
		out = append(out, h)
	}
	return out, sc.Err()
}
