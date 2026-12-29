package query

import "testing"

func FuzzParse(f *testing.F) {
	seeds := []string{
		"",
		`port:443 service:https`,
		`title:"nginx \\"admin\\"" AND NOT country:US`,
		`(cve:CVE-2026-1234 OR kev:true) ip:10.0.0.0/8`,
		`host:example.com port:80..443`,
		`(((((((((`,
		`"unterminated \" quote \\`,
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, input string) {
		if len(input) > 8192 {
			return
		}
		_, _ = Parse(input)
	})
}
