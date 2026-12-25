// Package audit provides an append-only, tamper-evident SHA-256 hash-chained
// JSONL audit trail logger and verifier. No raw secrets are ever recorded.
package audit

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

const GenesisHash = "0000000000000000000000000000000000000000000000000000000000000000"

type Entry struct {
	Seq          int      `json:"seq"`
	Timestamp    string   `json:"timestamp"`
	Action       string   `json:"action"`
	Target       string   `json:"target"`
	DryRun       bool     `json:"dry_run"`
	Modules      []string `json:"modules"`
	FindingCount int      `json:"finding_count"`
	PolicyPassed bool     `json:"policy_passed"`
	PrevHash     string   `json:"prev_hash"`
	Hash         string   `json:"hash"`
}

func computeHash(e Entry) string {
	canon := fmt.Sprintf("%d|%s|%s|%s|%t|%v|%d|%t",
		e.Seq, e.Timestamp, e.Action, e.Target, e.DryRun, e.Modules, e.FindingCount, e.PolicyPassed)
	sum := sha256.Sum256([]byte(e.PrevHash + ":" + canon))
	return hex.EncodeToString(sum[:])
}

// Append writes a new hash-chained audit record to path.
func Append(path string, e Entry) (Entry, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil && filepath.Dir(path) != "." {
		return e, err
	}
	prevHash := GenesisHash
	seq := 1

	if existing, err := os.Open(path); err == nil {
		sc := bufio.NewScanner(existing)
		for sc.Scan() {
			line := sc.Text()
			if line == "" {
				continue
			}
			var last Entry
			if json.Unmarshal([]byte(line), &last) == nil {
				prevHash = last.Hash
				seq = last.Seq + 1
			}
		}
		_ = existing.Close()
	}

	e.Seq = seq
	if e.Timestamp == "" {
		e.Timestamp = time.Now().UTC().Format(time.RFC3339)
	}
	e.PrevHash = prevHash
	e.Hash = computeHash(e)

	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return e, err
	}
	defer f.Close()

	line, err := json.Marshal(e)
	if err != nil {
		return e, err
	}
	if _, err := f.Write(append(line, '\n')); err != nil {
		return e, err
	}
	return e, nil
}

// Verify validates the entire SHA-256 hash chain in an audit JSONL file.
func Verify(path string) (int, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()

	expectedPrev := GenesisHash
	expectedSeq := 1
	count := 0
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			continue
		}
		var e Entry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			return count, fmt.Errorf("line %d: invalid JSON: %w", expectedSeq, err)
		}
		if e.Seq != expectedSeq {
			return count, fmt.Errorf("sequence mismatch: expected %d, got %d", expectedSeq, e.Seq)
		}
		if e.PrevHash != expectedPrev {
			return count, fmt.Errorf("chain broken at seq %d: prev_hash mismatch", e.Seq)
		}
		actualHash := computeHash(e)
		if e.Hash != actualHash {
			return count, fmt.Errorf("tampering detected at seq %d: hash mismatch", e.Seq)
		}
		expectedPrev = e.Hash
		expectedSeq++
		count++
	}
	return count, sc.Err()
}
