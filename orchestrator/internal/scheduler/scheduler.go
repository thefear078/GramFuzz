// Package scheduler implements a concurrent DAG task graph executor
// with topological ordering, cycle detection, dry-run planning, and worker pooling.
package scheduler

import (
	"context"
	"errors"
	"fmt"
	"sync"
)

// Task represents a single node in the execution DAG.
type Task struct {
	ID        string
	DependsOn []string
	Run       func(ctx context.Context) error
}

// Result records execution outcome for a single task.
type Result struct {
	ID      string
	Skipped bool
	Err     error
}

// TopologicalOrder validates dependencies, rejects cycles, and returns execution order.
func TopologicalOrder(tasks []Task) ([]string, error) {
	byID := make(map[string]Task, len(tasks))
	for _, t := range tasks {
		if _, dup := byID[t.ID]; dup {
			return nil, fmt.Errorf("duplicate task id %q", t.ID)
		}
		byID[t.ID] = t
	}
	inDeg := make(map[string]int, len(tasks))
	adj := make(map[string][]string, len(tasks))
	for _, t := range tasks {
		inDeg[t.ID] = 0
	}
	for _, t := range tasks {
		for _, dep := range t.DependsOn {
			if _, ok := byID[dep]; !ok {
				return nil, fmt.Errorf("task %q depends on unknown task %q", t.ID, dep)
			}
			adj[dep] = append(adj[dep], t.ID)
			inDeg[t.ID]++
		}
	}

	var queue []string
	for _, t := range tasks {
		if inDeg[t.ID] == 0 {
			queue = append(queue, t.ID)
		}
	}

	var order []string
	for len(queue) > 0 {
		id := queue[0]
		queue = queue[1:]
		order = append(order, id)
		for _, next := range adj[id] {
			inDeg[next]--
			if inDeg[next] == 0 {
				queue = append(queue, next)
			}
		}
	}
	if len(order) != len(tasks) {
		return nil, errors.New("cycle detected in task dependency graph")
	}
	return order, nil
}

// Execute runs tasks respecting DAG dependencies and bounded concurrency.
// When dryRun is true, tasks are validated and marked skipped without execution.
func Execute(ctx context.Context, tasks []Task, maxWorkers int, dryRun bool) ([]Result, error) {
	order, err := TopologicalOrder(tasks)
	if err != nil {
		return nil, err
	}
	if dryRun {
		results := make([]Result, 0, len(order))
		for _, id := range order {
			results = append(results, Result{ID: id, Skipped: true})
		}
		return results, nil
	}
	if maxWorkers <= 0 {
		maxWorkers = 4
	}

	byID := make(map[string]Task, len(tasks))
	remaining := make(map[string]int, len(tasks))
	dependents := make(map[string][]string, len(tasks))
	for _, t := range tasks {
		byID[t.ID] = t
		remaining[t.ID] = len(t.DependsOn)
		for _, dep := range t.DependsOn {
			dependents[dep] = append(dependents[dep], t.ID)
		}
	}

	sem := make(chan struct{}, maxWorkers)
	doneCh := make(chan Result, len(tasks))
	var mu sync.Mutex
	var results []Result
	failed := make(map[string]bool)
	launched := 0

	var launch func(id string)
	launch = func(id string) {
		launched++
		t := byID[id]
		go func() {
			for _, dep := range t.DependsOn {
				mu.Lock()
				depFailed := failed[dep]
				mu.Unlock()
				if depFailed {
					doneCh <- Result{ID: id, Skipped: true, Err: fmt.Errorf("dependency %q failed", dep)}
					return
				}
			}
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				doneCh <- Result{ID: id, Err: ctx.Err()}
				return
			}
			err := t.Run(ctx)
			doneCh <- Result{ID: id, Err: err}
		}()
	}

	for _, t := range tasks {
		if remaining[t.ID] == 0 {
			launch(t.ID)
		}
	}

	for received := 0; received < len(tasks); received++ {
		res := <-doneCh
		mu.Lock()
		results = append(results, res)
		if res.Err != nil {
			failed[res.ID] = true
		}
		for _, next := range dependents[res.ID] {
			remaining[next]--
			if remaining[next] == 0 {
				launch(next)
			}
		}
		mu.Unlock()
	}

	_ = launched
	return results, nil
}
