// Command gen_trivydb_fixture writes a small, hand-built BoltDB file that
// exercises every bucket shape spec 013 ("trivy-db ingestion") documents
// under "trivy-db schema", for use as swivy's committed test fixture
// (tests/fixtures/trivydb/mini.trivy.db). It is not part of the Zig build
// and is not shipped; it exists only to (re)generate that fixture file.
//
// Usage:
//
//	go run . <output-path>
//
// Run with no arguments, it writes ../../tests/fixtures/trivydb/mini.trivy.db
// relative to this directory.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	bolt "go.etcd.io/bbolt"
)

// cvssEntry mirrors trivy-db's per-vendor CVSS map value shape:
// {"V2Vector":..., "V2Score":..., "V3Vector":..., "V3Score":...}.
type cvssEntry struct {
	V2Vector string  `json:"V2Vector,omitempty"`
	V2Score  float64 `json:"V2Score,omitempty"`
	V3Vector string  `json:"V3Vector,omitempty"`
	V3Score  float64 `json:"V3Score,omitempty"`
}

// vulnerability mirrors the "vulnerability" bucket's shared-metadata value
// shape (spec.md's "trivy-db schema" section).
type vulnerability struct {
	Title          string               `json:"Title,omitempty"`
	Description    string               `json:"Description,omitempty"`
	Severity       string               `json:"Severity,omitempty"`
	VendorSeverity map[string]int       `json:"VendorSeverity,omitempty"`
	CVSS           map[string]cvssEntry `json:"CVSS,omitempty"`
	References     []string             `json:"References,omitempty"`
}

// dataSource mirrors the "data-source" bucket's value shape.
type dataSource struct {
	ID   string `json:"ID"`
	Name string `json:"Name"`
	URL  string `json:"URL"`
}

// osAdvisory mirrors one entry inside an OS-distro nested package bucket:
// either {"FixedVersion":"..."} or {"Severity":N}, never both (per
// spec.md's empirical observation). The wolfi sentinel FixedVersion "0"
// is written as a plain string as well, indistinguishable at this layer
// from a real fixed version — that's the point.
type osAdvisory struct {
	FixedVersion string `json:"FixedVersion,omitempty"`
	Severity     *int   `json:"Severity,omitempty"`
}

// ecosystemAdvisory mirrors one entry inside a language-ecosystem nested
// package bucket.
type ecosystemAdvisory struct {
	VendorIDs          []string `json:"VendorIDs"`
	VulnerableVersions []string `json:"VulnerableVersions"`
}

const (
	bucketVulnerability = "vulnerability"
	bucketDataSource    = "data-source"
	bucketDebian12      = "debian 12"
	bucketWolfi         = "wolfi"
	bucketNpmGHSA       = "npm::GitHub Security Advisory npm"
)

// Advisory IDs and package names used across buckets, named here once so
// the "reuse an advisory ID across buckets" join-path requirement is
// explicit and easy to cross-check against the final answer text.
const (
	cveOpensslFixed   = "CVE-2023-1111" // vulnerability bucket + debian 12/openssl (has FixedVersion)
	cveOpensslSevOnly = "CVE-2023-3333" // debian 12/openssl only (Severity, no FixedVersion)
	cveOnlyInVuln     = "CVE-2023-2222" // vulnerability bucket only, not referenced by any distro bucket
	cveWolfiSentinel  = "CVE-2023-4444" // wolfi/openssl, FixedVersion sentinel "0"
	ghsaLodash        = "GHSA-xxxx-xxxx-xxxx"
	pkgOpenssl        = "openssl"
	pkgLodash         = "lodash"
)

func build(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("mkdir: %w", err)
	}
	// bolt.Open refuses to overwrite-in-place cleanly if a stale file is
	// present with incompatible locking state; start from a clean slate
	// so re-running this generator is reproducible from scratch.
	_ = os.Remove(path)

	db, err := bolt.Open(path, 0o644, nil)
	if err != nil {
		return fmt.Errorf("open: %w", err)
	}
	defer db.Close()

	return db.Update(func(tx *bolt.Tx) error {
		if err := writeVulnerabilityBucket(tx); err != nil {
			return err
		}
		if err := writeDataSourceBucket(tx); err != nil {
			return err
		}
		if err := writeDebian12Bucket(tx); err != nil {
			return err
		}
		if err := writeWolfiBucket(tx); err != nil {
			return err
		}
		if err := writeNpmBucket(tx); err != nil {
			return err
		}
		return nil
	})
}

func putJSON(b *bolt.Bucket, key string, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("marshal %s: %w", key, err)
	}
	return b.Put([]byte(key), data)
}

func writeVulnerabilityBucket(tx *bolt.Tx) error {
	b, err := tx.CreateBucketIfNotExists([]byte(bucketVulnerability))
	if err != nil {
		return err
	}

	if err := putJSON(b, cveOpensslFixed, vulnerability{
		Title:       "OpenSSL: heap buffer overflow in X.509 certificate verification",
		Description: "A crafted X.509 certificate can trigger a heap buffer overflow during chain verification, leading to a crash or potential code execution.",
		Severity:    "HIGH",
		VendorSeverity: map[string]int{
			"nvd":    3,
			"redhat": 2,
		},
		CVSS: map[string]cvssEntry{
			"nvd": {
				V3Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
				V3Score:  7.5,
			},
		},
		References: []string{
			"https://www.openssl.org/news/secadv/20230101.txt",
			"https://nvd.nist.gov/vuln/detail/CVE-2023-1111",
		},
	}); err != nil {
		return err
	}

	if err := putJSON(b, cveOnlyInVuln, vulnerability{
		Title:    "Example library: denial of service via crafted input",
		Severity: "MEDIUM",
		VendorSeverity: map[string]int{
			"nvd": 2,
		},
	}); err != nil {
		return err
	}

	// A sparse third entry: no Title/Description/CVSS, just a Severity,
	// covering the "fields are sparse" edge case spec.md calls out. Also
	// reused (by ID) in the debian 12/openssl bucket below, as a
	// Severity-only distro record, so the join path is exercised for
	// this advisory too, alongside the fully-populated one.
	if err := putJSON(b, cveOpensslSevOnly, vulnerability{
		Severity: "LOW",
	}); err != nil {
		return err
	}

	return nil
}

func writeDataSourceBucket(tx *bolt.Tx) error {
	b, err := tx.CreateBucketIfNotExists([]byte(bucketDataSource))
	if err != nil {
		return err
	}
	if err := putJSON(b, bucketDebian12, dataSource{
		ID:   "debian",
		Name: "Debian Security Tracker",
		URL:  "https://security-tracker.debian.org/tracker/",
	}); err != nil {
		return err
	}
	if err := putJSON(b, bucketWolfi, dataSource{
		ID:   "wolfi",
		Name: "Wolfi Secdb",
		URL:  "https://github.com/wolfi-dev/advisories",
	}); err != nil {
		return err
	}
	return nil
}

func writeDebian12Bucket(tx *bolt.Tx) error {
	top, err := tx.CreateBucketIfNotExists([]byte(bucketDebian12))
	if err != nil {
		return err
	}
	pkg, err := top.CreateBucketIfNotExists([]byte(pkgOpenssl))
	if err != nil {
		return err
	}

	// Advisory record with a FixedVersion, whose ID also exists in the
	// vulnerability bucket (join-path test).
	if err := putJSON(pkg, cveOpensslFixed, osAdvisory{
		FixedVersion: "1.2.3-1",
	}); err != nil {
		return err
	}

	// Severity-only record (no FixedVersion): no known fix yet.
	sev := 3
	if err := putJSON(pkg, cveOpensslSevOnly, osAdvisory{
		Severity: &sev,
	}); err != nil {
		return err
	}

	return nil
}

func writeWolfiBucket(tx *bolt.Tx) error {
	top, err := tx.CreateBucketIfNotExists([]byte(bucketWolfi))
	if err != nil {
		return err
	}
	pkg, err := top.CreateBucketIfNotExists([]byte(pkgOpenssl))
	if err != nil {
		return err
	}

	// The wolfi "FixedVersion":"0" sentinel, spec.md's edge case.
	if err := putJSON(pkg, cveWolfiSentinel, osAdvisory{
		FixedVersion: "0",
	}); err != nil {
		return err
	}

	return nil
}

func writeNpmBucket(tx *bolt.Tx) error {
	top, err := tx.CreateBucketIfNotExists([]byte(bucketNpmGHSA))
	if err != nil {
		return err
	}
	pkg, err := top.CreateBucketIfNotExists([]byte(pkgLodash))
	if err != nil {
		return err
	}

	if err := putJSON(pkg, ghsaLodash, ecosystemAdvisory{
		VendorIDs:          []string{ghsaLodash},
		VulnerableVersions: []string{">=1.0.0, <2.0.0"},
	}); err != nil {
		return err
	}

	return nil
}

func main() {
	out := filepath.Join("..", "..", "tests", "fixtures", "trivydb", "mini.trivy.db")
	if len(os.Args) > 1 {
		out = os.Args[1]
	}
	if err := build(out); err != nil {
		fmt.Fprintln(os.Stderr, "gen_trivydb_fixture:", err)
		os.Exit(1)
	}
	abs, err := filepath.Abs(out)
	if err != nil {
		abs = out
	}
	info, err := os.Stat(out)
	if err != nil {
		fmt.Fprintln(os.Stderr, "gen_trivydb_fixture: stat:", err)
		os.Exit(1)
	}
	fmt.Printf("wrote %s (%d bytes)\n", abs, info.Size())
}
