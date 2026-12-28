package main

import (
	"testing"
	"time"
)

func TestParseCVEDateBoundaries(t *testing.T) {
	from, err := parseCVEDate("2025-01-01", false)
	if err != nil {
		t.Fatal(err)
	}
	if want := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC); !from.Equal(want) {
		t.Fatalf("from=%s want %s", from, want)
	}
	to, err := parseCVEDate("2025-01-31", true)
	if err != nil {
		t.Fatal(err)
	}
	if want := time.Date(2025, 2, 1, 0, 0, 0, 0, time.UTC); !to.Equal(want) {
		t.Fatalf("to=%s want %s", to, want)
	}
	now, err := parseCVEDate("now", true)
	if err != nil || now.IsZero() {
		t.Fatalf("now: %s %v", now, err)
	}
	if _, err := parseCVEDate("yesterday", false); err == nil {
		t.Fatal("invalid date accepted")
	}
	if _, err := parseCVEDate("", false); err != nil {
		t.Fatalf("empty date must mean unset: %v", err)
	}
}

func TestParseCVEYears(t *testing.T) {
	years, err := parseCVEYears("2025, 2026,2025")
	if err != nil {
		t.Fatal(err)
	}
	if len(years) != 3 || years[0] != 2025 || years[1] != 2026 || years[2] != 2025 {
		t.Fatalf("years=%v", years)
	}
	if _, err := parseCVEYears("20xx"); err == nil {
		t.Fatal("invalid year accepted")
	}
}
