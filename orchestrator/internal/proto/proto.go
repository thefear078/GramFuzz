// Package proto implements the versioned v1 contract between the Go orchestrator
// and the Rust core engine:
//  1. Proto3 binary wire-format encoder/decoder matching proto/v1/engine.proto.
//  2. JSON-RPC 2.0 structs matching tf-protocol.
package proto

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
)

const (
	ProtocolVersion = "1.0"
	JSONRPCVersion  = "2.0"
)

// Remediation describes actionable defensive guidance for a finding.
type Remediation struct {
	Summary    string   `json:"summary"`
	FixExample string   `json:"fix_example"`
	References []string `json:"references"`
}

// DefenseMapping links a finding to CWE, CVE, frameworks, ATT&CK Mitigations, D3FEND, and Sigma.
type DefenseMapping struct {
	CWE            []string `json:"cwe"`
	CVERefs        []string `json:"cve_refs"`
	FrameworkRefs  []string `json:"framework_refs"`
	MitigationRefs []string `json:"mitigation_refs"`
	D3FENDRefs     []string `json:"d3fend_refs"`
	SigmaRefs      []string `json:"sigma_refs"`
}

// Finding represents a single defensive audit observation.
type Finding struct {
	ID               string         `json:"id"`
	RuleID           string         `json:"rule_id"`
	ModuleID         string         `json:"module_id"`
	Title            string         `json:"title"`
	Description      string         `json:"description"`
	Severity         string         `json:"severity"`
	Score            float64        `json:"score"`
	Confidence       string         `json:"confidence"`
	FilePath         string         `json:"file_path"`
	Line             uint32         `json:"line"`
	EvidenceRedacted string         `json:"evidence_redacted"`
	Fingerprint      string         `json:"fingerprint"`
	Remediation      Remediation    `json:"remediation"`
	Defense          DefenseMapping `json:"defense"`
}

// Component represents a software dependency extracted for CycloneDX SBOM generation.
type Component struct {
	Name       string `json:"name"`
	Version    string `json:"version"`
	Ecosystem  string `json:"ecosystem"`
	PURL       string `json:"purl"`
	SourceFile string `json:"source_file"`
}

// CoverageReport summarizes Blue Team defensive detection coverage.
type CoverageReport struct {
	CoveragePercent        float64  `json:"coverage_percent"`
	CoveredControls        uint32   `json:"covered_controls"`
	TotalControls          uint32   `json:"total_controls"`
	RecommendedSigmaRules  []string `json:"recommended_sigma_rules"`
	RecommendedMitigations []string `json:"recommended_mitigations"`
	UncoveredDomains       []string `json:"uncovered_domains"`
}

// ScanResponse is returned by engine.scan.
type ScanResponse struct {
	ProtocolVersion  string         `json:"protocol_version"`
	TargetPath       string         `json:"target_path"`
	FilesScanned     uint32         `json:"files_scanned"`
	InlineSuppressed uint32         `json:"inline_suppressed"`
	Findings         []Finding      `json:"findings"`
	Components       []Component    `json:"components"`
	Coverage         CoverageReport `json:"coverage"`
}

// HandshakeResponse is returned by engine.handshake.
type HandshakeResponse struct {
	ServerName      string   `json:"server_name"`
	EngineVersion   string   `json:"engine_version"`
	ProtocolVersion string   `json:"protocol_version"`
	Compatible      bool     `json:"compatible"`
	Capabilities    []string `json:"capabilities"`
}

// ModuleDescriptor mirrors modules/*/manifest.toml.
type ModuleDescriptor struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Category    string   `json:"category"`
	Phase       string   `json:"phase"`
	Risk        string   `json:"risk"`
	DryRun      bool     `json:"dry_run"`
	Description string   `json:"description"`
	Frameworks  []string `json:"frameworks"`
	CWE         []string `json:"cwe"`
	Mitigations []string `json:"mitigations"`
	D3FEND      []string `json:"d3fend"`
	SigmaRules  []string `json:"sigma_rules"`
	Inputs      []string `json:"inputs"`
	Outputs     []string `json:"outputs"`
	Tests       []string `json:"tests"`
}

// KBSummaryResponse summarizes the offline knowledge base.
type KBSummaryResponse struct {
	AdvisoryCount   uint32   `json:"advisory_count"`
	MitigationCount uint32   `json:"mitigation_count"`
	D3FENDCount     uint32   `json:"d3fend_count"`
	SigmaRuleCount  uint32   `json:"sigma_rule_count"`
	Ecosystems      []string `json:"ecosystems"`
}

// PluginVerifyResponse describes plugin integrity and sandbox checks.
type PluginVerifyResponse struct {
	ID             string   `json:"id"`
	Name           string   `json:"name"`
	Version        string   `json:"version"`
	Kind           string   `json:"kind"`
	ExpectedSHA256 string   `json:"expected_sha256"`
	ActualSHA256   string   `json:"actual_sha256"`
	DigestValid    bool     `json:"digest_valid"`
	SandboxValid   bool     `json:"sandbox_valid"`
	Exports        []string `json:"exports"`
	Imports        []string `json:"imports"`
	Errors         []string `json:"errors"`
}

// WireWriter encodes Proto3 binary wire messages matching proto/v1/engine.proto.
type WireWriter struct {
	buf []byte
}

func (w *WireWriter) Bytes() []byte { return w.buf }

func (w *WireWriter) writeVarint(v uint64) {
	for v >= 0x80 {
		w.buf = append(w.buf, byte(v&0x7f)|0x80)
		v >>= 7
	}
	w.buf = append(w.buf, byte(v))
}

func (w *WireWriter) writeTag(field uint32, wireType uint32) {
	w.writeVarint((uint64(field) << 3) | uint64(wireType))
}

func (w *WireWriter) WriteString(field uint32, s string) {
	if s == "" {
		return
	}
	w.writeTag(field, 2)
	w.writeVarint(uint64(len(s)))
	w.buf = append(w.buf, s...)
}

func (w *WireWriter) WriteU32(field uint32, v uint32) {
	if v == 0 {
		return
	}
	w.writeTag(field, 0)
	w.writeVarint(uint64(v))
}

func (w *WireWriter) WriteF64(field uint32, v float64) {
	if v == 0 {
		return
	}
	w.writeTag(field, 1)
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], math.Float64bits(v))
	w.buf = append(w.buf, b[:]...)
}

func (w *WireWriter) WriteMessage(field uint32, msg []byte) {
	if len(msg) == 0 {
		return
	}
	w.writeTag(field, 2)
	w.writeVarint(uint64(len(msg)))
	w.buf = append(w.buf, msg...)
}

// WireReader decodes Proto3 binary wire messages.
type WireReader struct {
	data []byte
	pos  int
}

func NewWireReader(data []byte) *WireReader { return &WireReader{data: data} }

func (r *WireReader) EOF() bool { return r.pos >= len(r.data) }

func (r *WireReader) readVarint() (uint64, error) {
	var res uint64
	var shift uint
	for {
		if r.pos >= len(r.data) {
			return 0, errors.New("truncated varint")
		}
		b := r.data[r.pos]
		r.pos++
		res |= uint64(b&0x7f) << shift
		if b&0x80 == 0 {
			return res, nil
		}
		shift += 7
		if shift >= 64 {
			return 0, errors.New("varint overflow")
		}
	}
}

func (r *WireReader) readTag() (uint32, uint32, error) {
	raw, err := r.readVarint()
	if err != nil {
		return 0, 0, err
	}
	return uint32(raw >> 3), uint32(raw & 0x07), nil
}

func (r *WireReader) readBytes() ([]byte, error) {
	n, err := r.readVarint()
	if err != nil {
		return nil, err
	}
	rem := len(r.data) - r.pos
	if n > uint64(rem) {
		return nil, errors.New("truncated length-delimited field")
	}
	size := int(n)
	out := r.data[r.pos : r.pos+size]
	r.pos += size
	return out, nil
}

func (r *WireReader) readString() (string, error) {
	b, err := r.readBytes()
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func (r *WireReader) readF64() (float64, error) {
	if r.pos+8 > len(r.data) {
		return 0, errors.New("truncated 64-bit field")
	}
	bits := binary.LittleEndian.Uint64(r.data[r.pos : r.pos+8])
	r.pos += 8
	return math.Float64frombits(bits), nil
}

func (r *WireReader) skip(wt uint32) error {
	switch wt {
	case 0:
		_, err := r.readVarint()
		return err
	case 1:
		_, err := r.readF64()
		return err
	case 2:
		_, err := r.readBytes()
		return err
	case 5:
		if r.pos+4 > len(r.data) {
			return errors.New("truncated 32-bit field")
		}
		r.pos += 4
		return nil
	default:
		return fmt.Errorf("unsupported wire type %d", wt)
	}
}

// EncodeFindingProto serializes a Finding using proto/v1/engine.proto field numbers.
func EncodeFindingProto(f Finding) []byte {
	var w WireWriter
	w.WriteString(1, f.ID)
	w.WriteString(2, f.RuleID)
	w.WriteString(3, f.ModuleID)
	w.WriteString(4, f.Title)
	w.WriteString(5, f.Description)
	w.WriteString(6, f.Severity)
	w.WriteF64(7, f.Score)
	w.WriteString(8, f.Confidence)
	w.WriteString(9, f.FilePath)
	w.WriteU32(10, f.Line)
	w.WriteString(11, f.EvidenceRedacted)
	w.WriteString(12, f.Fingerprint)

	var rem WireWriter
	rem.WriteString(1, f.Remediation.Summary)
	rem.WriteString(2, f.Remediation.FixExample)
	for _, ref := range f.Remediation.References {
		rem.WriteString(3, ref)
	}
	w.WriteMessage(13, rem.Bytes())

	var def WireWriter
	for _, c := range f.Defense.CWE {
		def.WriteString(1, c)
	}
	for _, c := range f.Defense.CVERefs {
		def.WriteString(2, c)
	}
	for _, c := range f.Defense.FrameworkRefs {
		def.WriteString(3, c)
	}
	for _, c := range f.Defense.MitigationRefs {
		def.WriteString(4, c)
	}
	for _, c := range f.Defense.D3FENDRefs {
		def.WriteString(5, c)
	}
	for _, c := range f.Defense.SigmaRefs {
		def.WriteString(6, c)
	}
	w.WriteMessage(14, def.Bytes())

	return w.Bytes()
}

// DecodeFindingProto deserializes a Finding produced by Rust tf-protocol or Go EncodeFindingProto.
func DecodeFindingProto(data []byte) (Finding, error) {
	r := NewWireReader(data)
	var f Finding
	for !r.EOF() {
		field, wt, err := r.readTag()
		if err != nil {
			return f, err
		}
		switch field {
		case 1:
			f.ID, err = r.readString()
		case 2:
			f.RuleID, err = r.readString()
		case 3:
			f.ModuleID, err = r.readString()
		case 4:
			f.Title, err = r.readString()
		case 5:
			f.Description, err = r.readString()
		case 6:
			f.Severity, err = r.readString()
		case 7:
			f.Score, err = r.readF64()
		case 8:
			f.Confidence, err = r.readString()
		case 9:
			f.FilePath, err = r.readString()
		case 10:
			var v uint64
			v, err = r.readVarint()
			f.Line = uint32(v)
		case 11:
			f.EvidenceRedacted, err = r.readString()
		case 12:
			f.Fingerprint, err = r.readString()
		case 13:
			var sub []byte
			sub, err = r.readBytes()
			if err == nil {
				sr := NewWireReader(sub)
				for !sr.EOF() {
					sf, swt, serr := sr.readTag()
					if serr != nil {
						return f, serr
					}
					switch sf {
					case 1:
						f.Remediation.Summary, err = sr.readString()
					case 2:
						f.Remediation.FixExample, err = sr.readString()
					case 3:
						var s string
						s, err = sr.readString()
						f.Remediation.References = append(f.Remediation.References, s)
					default:
						err = sr.skip(swt)
					}
					if err != nil {
						return f, err
					}
				}
			}
		case 14:
			var sub []byte
			sub, err = r.readBytes()
			if err == nil {
				sr := NewWireReader(sub)
				for !sr.EOF() {
					sf, swt, serr := sr.readTag()
					if serr != nil {
						return f, serr
					}
					var s string
					switch sf {
					case 1:
						s, err = sr.readString()
						f.Defense.CWE = append(f.Defense.CWE, s)
					case 2:
						s, err = sr.readString()
						f.Defense.CVERefs = append(f.Defense.CVERefs, s)
					case 3:
						s, err = sr.readString()
						f.Defense.FrameworkRefs = append(f.Defense.FrameworkRefs, s)
					case 4:
						s, err = sr.readString()
						f.Defense.MitigationRefs = append(f.Defense.MitigationRefs, s)
					case 5:
						s, err = sr.readString()
						f.Defense.D3FENDRefs = append(f.Defense.D3FENDRefs, s)
					case 6:
						s, err = sr.readString()
						f.Defense.SigmaRefs = append(f.Defense.SigmaRefs, s)
					default:
						err = sr.skip(swt)
					}
					if err != nil {
						return f, err
					}
				}
			}
		default:
			err = r.skip(wt)
		}
		if err != nil {
			return f, err
		}
	}
	return f, nil
}
