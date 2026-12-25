package scheduler

import (
	"context"
	"sync"
	"testing"
)

func TestDAGOrderAndDryRun(t *testing.T) {
	var mu sync.Mutex
	var executed []string
	tasks := []Task{
		{ID: "c", DependsOn: []string{"b"}, Run: func(context.Context) error { mu.Lock(); executed = append(executed, "c"); mu.Unlock(); return nil }},
		{ID: "a", Run: func(context.Context) error { mu.Lock(); executed = append(executed, "a"); mu.Unlock(); return nil }},
		{ID: "b", DependsOn: []string{"a"}, Run: func(context.Context) error { mu.Lock(); executed = append(executed, "b"); mu.Unlock(); return nil }},
	}

	dryRes, err := Execute(context.Background(), tasks, 2, true)
	if err != nil {
		t.Fatalf("dry-run failed: %v", err)
	}
	if len(dryRes) != 3 || !dryRes[0].Skipped || dryRes[0].ID != "a" || dryRes[2].ID != "c" {
		t.Fatalf("unexpected dry-run order: %+v", dryRes)
	}
	if len(executed) != 0 {
		t.Fatalf("dry-run executed tasks unexpectedly: %v", executed)
	}

	res, err := Execute(context.Background(), tasks, 2, false)
	if err != nil {
		t.Fatalf("execute failed: %v", err)
	}
	if len(res) != 3 || stringsJoin(executed) != "a,b,c" {
		t.Fatalf("unexpected execution order: %v", executed)
	}
}

func TestCycleRejected(t *testing.T) {
	tasks := []Task{
		{ID: "a", DependsOn: []string{"b"}},
		{ID: "b", DependsOn: []string{"a"}},
	}
	if _, err := TopologicalOrder(tasks); err == nil {
		t.Fatal("expected cycle error")
	}
}

func stringsJoin(s []string) string {
	out := ""
	for i, v := range s {
		if i > 0 {
			out += ","
		}
		out += v
	}
	return out
}
