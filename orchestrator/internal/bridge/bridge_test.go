package bridge

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/thefear078/GramFuzz/orchestrator/internal/proto"
)

func resolveRepoPath(t *testing.T, rel string) string {
	t.Helper()
	p := filepath.Join("..", "..", "..", rel)
	abs, err := filepath.Abs(p)
	if err != nil {
		t.Fatal(err)
	}
	return abs
}

func TestBridgeLifecycleAndRPCMethods(t *testing.T) {
	bin, err := ResolveCoreBinary()
	if err != nil {
		// Try repo-relative bin/ when running inside internal/bridge
		cand := resolveRepoPath(t, filepath.Join("bin", "gramfuzz-core.exe"))
		if _, stErr := os.Stat(cand); stErr == nil {
			bin = cand
		} else {
			t.Skipf("gramfuzz-core binary unavailable: %v", err)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	client, hs, err := Start(ctx, bin)
	if err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	defer client.Close()

	if !hs.Compatible || hs.ServerName != "gramfuzz-core" {
		t.Fatalf("unexpected handshake: %+v", hs)
	}

	var mods []proto.ModuleDescriptor
	if err := client.Call(ctx, "engine.list_modules", map[string]any{
		"modules_path": resolveRepoPath(t, "modules"),
	}, &mods); err != nil {
		t.Fatalf("list_modules failed: %v", err)
	}
	if len(mods) < 11 {
		t.Fatalf("expected >= 11 modules, got %d", len(mods))
	}

	var kb proto.KBSummaryResponse
	if err := client.Call(ctx, "engine.kb_summary", map[string]any{
		"kb_path": resolveRepoPath(t, "kb"),
	}, &kb); err != nil {
		t.Fatalf("kb_summary failed: %v", err)
	}
	if kb.AdvisoryCount < 28 || kb.SigmaRuleCount < 7 {
		t.Fatalf("unexpected kb summary: %+v", kb)
	}

	var scan proto.ScanResponse
	if err := client.Call(ctx, "engine.scan", map[string]any{
		"target_path": resolveRepoPath(t, "samples"),
		"kb_path":     resolveRepoPath(t, "kb"),
		"rules_path":  resolveRepoPath(t, filepath.Join("samples", "custom-rules")),
	}, &scan); err != nil {
		t.Fatalf("scan failed: %v", err)
	}
	if len(scan.Findings) == 0 || scan.InlineSuppressed < 1 {
		t.Fatalf("expected findings and inline suppression, got findings=%d inline=%d", len(scan.Findings), scan.InlineSuppressed)
	}

	// Unknown RPC method returns clean error
	if err := client.Call(ctx, "engine.does_not_exist", map[string]any{}, nil); err == nil {
		t.Fatal("expected error for unknown RPC method")
	}
}
