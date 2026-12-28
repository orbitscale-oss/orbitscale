package store

import "testing"

func TestExposureFindingFingerprintCanonicalIdentity(t *testing.T) {
	first := ExposureFindingFingerprint(
		"Example.test", "https://Example.test/admin/", " Auth Bypass ",
		"  Admin   Bypass ", "cve-2026-1234", "artex", "artex-1",
	)
	second := ExposureFindingFingerprint(
		"example.test", "https://example.test/admin", "auth bypass",
		"admin bypass", "CVE-2026-1234", "checkup", "checkup-9",
	)
	if first != second {
		t.Fatalf("canonical identity depends on source: %s != %s", first, second)
	}
	third := ExposureFindingFingerprint(
		"example.test", "https://example.test/admin", "auth bypass",
		"admin bypass", "CVE-2026-9999", "artex", "artex-1",
	)
	if third == first {
		t.Fatal("CVE must participate in canonical identity")
	}
	cveOnlyA := ExposureFindingFingerprint("", "", "", "", "CVE-2026-7777", "artex", "a-9")
	cveOnlyB := ExposureFindingFingerprint("", "", "", "", "CVE-2026-7777", "strix", "s-9")
	if cveOnlyA != cveOnlyB {
		t.Fatal("CVE-only identity must still converge across sources")
	}
	known := ExposureFindingFingerprint(
		"backfill.test", "https://backfill.test/admin", "auth_bypass",
		"Backfill Admin", "CVE-2026-9000", "artex", "a-1",
	)
	if known != "74d8e5a38d856473b43e89733d4d98e9" {
		t.Fatalf("fingerprint changed; SQL backfill must be updated too: %s", known)
	}
	fallbackA := ExposureFindingFingerprint("", "", "", "", "", "strix", "finding-1")
	fallbackB := ExposureFindingFingerprint("", "", "", "", "", "strix", "finding-1")
	fallbackC := ExposureFindingFingerprint("", "", "", "", "", "artex", "finding-1")
	if fallbackA != fallbackB || fallbackA == fallbackC {
		t.Fatal("all-empty identity must fall back to source and source finding id")
	}
}
