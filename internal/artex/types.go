package artex

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// ID accepts both numeric and quoted-string identifiers. ARTEX uses numeric
// IDs for assets but string IDs for findings (and has changed representations
// across releases); strict int64 fields made an otherwise healthy sync fail.
type ID int64

func (id *ID) UnmarshalJSON(data []byte) error {
	data = bytes.TrimSpace(data)
	if len(data) == 0 || bytes.Equal(data, []byte("null")) {
		*id = 0
		return nil
	}
	s := string(data)
	if data[0] == '"' {
		var quoted string
		if err := json.Unmarshal(data, &quoted); err != nil {
			return err
		}
		s = quoted
	}
	s = strings.TrimSpace(s)
	if s == "" {
		*id = 0
		return nil
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return fmt.Errorf("artex id %q: %w", s, err)
	}
	*id = ID(n)
	return nil
}

func (id ID) Int64() int64 { return int64(id) }
