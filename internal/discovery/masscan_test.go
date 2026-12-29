package discovery

import (
	"strings"
	"testing"
)

func TestParseMasscanJSON(t *testing.T) {
	in := `{"ip":"192.0.2.1","ports":[{"port":80,"proto":"tcp","status":"open"},{"port":443,"proto":"tcp","status":"open"}]}
{"ip":"192.0.2.1","ports":[{"port":80,"proto":"tcp","status":"open"}]}
{"ip":"192.0.2.2","ports":[{"port":22,"proto":"tcp","status":"open"}]}
#masscan
`
	out, err := ParseJSONLines(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 2 || len(out["192.0.2.1"]) != 2 || out["192.0.2.2"][0] != 22 {
		t.Fatalf("out=%+v", out)
	}
}
