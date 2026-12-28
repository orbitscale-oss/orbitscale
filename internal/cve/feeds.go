package cve

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

type kevEnvelope struct {
	Vulnerabilities []struct {
		CVEID             string `json:"cveID"`
		VendorProject     string `json:"vendorProject"`
		Product           string `json:"product"`
		VulnerabilityName string `json:"vulnerabilityName"`
		DateAdded         string `json:"dateAdded"`
		ShortDescription  string `json:"shortDescription"`
		RequiredAction    string `json:"requiredAction"`
		DueDate           string `json:"dueDate"`
		KnownRansomware   string `json:"knownRansomwareCampaignUse"`
	} `json:"vulnerabilities"`
}

// ParseKEV parses the CISA Known Exploited Vulnerabilities JSON feed.
func ParseKEV(r io.Reader) ([]KEV, error) {
	var env kevEnvelope
	if err := json.NewDecoder(r).Decode(&env); err != nil {
		return nil, fmt.Errorf("parse KEV JSON: %w", err)
	}
	out := make([]KEV, 0, len(env.Vulnerabilities))
	for _, v := range env.Vulnerabilities {
		if strings.TrimSpace(v.CVEID) == "" {
			continue
		}
		out = append(out, KEV{
			CVEID:  strings.ToUpper(strings.TrimSpace(v.CVEID)),
			Vendor: v.VendorProject, Product: v.Product, Name: v.VulnerabilityName,
			DateAdded: parseDate(v.DateAdded), DueDate: parseDate(v.DueDate),
			Ransomware: v.KnownRansomware, Description: v.ShortDescription,
		})
	}
	return out, nil
}

func parseDate(s string) *time.Time {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	for _, layout := range []string{"2006-01-02", time.RFC3339} {
		if t, err := time.Parse(layout, s); err == nil {
			t = t.UTC()
			return &t
		}
	}
	return nil
}

// ParseEPSS parses the EPSS CSV (with or without the leading comment lines).
func ParseEPSS(r io.Reader) ([]EPSS, error) {
	var out []EPSS
	_, err := ParseEPSSBatches(r, 10000, func(batch []EPSS) error {
		out = append(out, batch...)
		return nil
	})
	return out, err
}

// ParseEPSSBatches streams EPSS CSV rows in bounded batches to avoid holding
// the entire feed in memory at once.
func ParseEPSSBatches(r io.Reader, batchSize int, fn func([]EPSS) error) (int, error) {
	if batchSize <= 0 {
		batchSize = 5000
	}
	cr := csv.NewReader(r)
	cr.FieldsPerRecord = -1
	cr.TrimLeadingSpace = true
	batch := make([]EPSS, 0, batchSize)
	total := 0
	sawHeader := false
	for {
		rec, err := cr.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return total, fmt.Errorf("parse EPSS CSV: %w", err)
		}
		if len(rec) == 0 {
			continue
		}
		if strings.HasPrefix(strings.TrimSpace(rec[0]), "#") {
			continue
		}
		if !sawHeader {
			if strings.EqualFold(strings.TrimSpace(rec[0]), "cve") {
				sawHeader = true
				continue
			}
			sawHeader = true
		}
		if len(rec) < 3 {
			continue
		}
		score, err1 := strconv.ParseFloat(strings.TrimSpace(rec[1]), 64)
		pct, err2 := strconv.ParseFloat(strings.TrimSpace(rec[2]), 64)
		if err1 != nil || err2 != nil {
			continue
		}
		batch = append(batch, EPSS{CVEID: strings.ToUpper(strings.TrimSpace(rec[0])), Score: score, Percentile: pct})
		if len(batch) >= batchSize {
			if err := fn(batch); err != nil {
				return total, err
			}
			total += len(batch)
			batch = batch[:0]
		}
	}
	if len(batch) > 0 {
		if err := fn(batch); err != nil {
			return total, err
		}
		total += len(batch)
	}
	return total, nil
}
