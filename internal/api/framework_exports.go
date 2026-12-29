package api

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"unicode"
)

func frameworkFilenamePart(value string) string {
	value = strings.TrimSpace(value)
	var out strings.Builder
	for _, r := range value {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
			out.WriteRune(r)
		}
		if out.Len() >= 80 {
			break
		}
	}
	if out.Len() == 0 {
		return "task"
	}
	return out.String()
}

func frameworkExportFormat(r *http.Request) string {
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format == "" {
		return "json"
	}
	return format
}

func writeFrameworkDownload(w http.ResponseWriter, filename, contentType string, payload []byte) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filename))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(payload)
}

func frameworkJSONDownload(value any) ([]byte, string, error) {
	payload, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return nil, "", err
	}
	return append(payload, '\n'), "application/json; charset=utf-8", nil
}

func csvSafeCell(cell string) string {
	if cell == "" {
		return ""
	}
	if cell[0] == '\t' || cell[0] == '\r' || cell[0] == '\n' {
		return "'" + cell
	}
	trimmed := strings.TrimLeftFunc(cell, unicode.IsSpace)
	if trimmed != "" {
		switch trimmed[0] {
		case '=', '+', '-', '@':
			return "'" + cell
		}
	}
	return cell
}

func frameworkCSVDownload(headers []string, rows [][]string) ([]byte, string, error) {
	var out bytes.Buffer
	writer := csv.NewWriter(&out)
	safeHeaders := make([]string, len(headers))
	for i, h := range headers {
		safeHeaders[i] = csvSafeCell(h)
	}
	if err := writer.Write(safeHeaders); err != nil {
		return nil, "", err
	}
	for _, row := range rows {
		safeRow := make([]string, len(row))
		for i, cell := range row {
			safeRow[i] = csvSafeCell(cell)
		}
		if err := writer.Write(safeRow); err != nil {
			return nil, "", err
		}
	}
	writer.Flush()
	if err := writer.Error(); err != nil {
		return nil, "", err
	}
	return out.Bytes(), "text/csv; charset=utf-8", nil
}

func frameworkIntCell(value *int) string {
	if value == nil {
		return ""
	}
	return strconv.Itoa(*value)
}

func isActiveBrowserMIME(contentType string) bool {
	ct := strings.ToLower(strings.TrimSpace(contentType))
	for _, marker := range []string{"text/html", "application/xhtml", "text/xml", "application/xml", "image/svg", "javascript"} {
		if strings.Contains(ct, marker) {
			return true
		}
	}
	return false
}

func firstExportString(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}
