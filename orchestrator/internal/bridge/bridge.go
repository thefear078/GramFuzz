// Package bridge manages a persistent JSON-RPC 2.0 subprocess running gramfuzz-core.
package bridge

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"sync/atomic"

	"github.com/thefear078/GramFuzz/orchestrator/internal/proto"
)

type Client struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	reader *bufio.Reader
	mu     sync.Mutex
	nextID atomic.Uint64
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      uint64          `json:"id"`
	Result  json.RawMessage `json:"result"`
	Error   *rpcError       `json:"error"`
}

// ResolveCoreBinary locates gramfuzz-core next to the orchestrator binary or in target/.
func ResolveCoreBinary() (string, error) {
	names := []string{"gramfuzz-core", "gramfuzz-core.exe"}
	var candidates []string
	if exe, err := os.Executable(); err == nil {
		dir := filepath.Dir(exe)
		for _, n := range names {
			candidates = append(candidates,
				filepath.Join(dir, n),
				filepath.Join(dir, "..", "target", "release", n),
				filepath.Join(dir, "..", "target", "debug", n),
			)
		}
	}
	for _, n := range names {
		candidates = append(candidates,
			filepath.Join("bin", n),
			filepath.Join("target", "release", n),
			filepath.Join("target", "debug", n),
			filepath.Join("..", "target", "release", n),
			filepath.Join("..", "target", "debug", n),
		)
	}
	for _, c := range candidates {
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			return filepath.Abs(c)
		}
	}
	return "", errors.New("could not locate gramfuzz-core binary; build it with `cargo build --release`")
}

// Start launches gramfuzz-core in --serve-stdio mode and verifies protocol handshake.
func Start(ctx context.Context, binaryPath string) (*Client, proto.HandshakeResponse, error) {
	cmd := exec.CommandContext(ctx, binaryPath, "--serve-stdio")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, proto.HandshakeResponse{}, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, proto.HandshakeResponse{}, err
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		return nil, proto.HandshakeResponse{}, fmt.Errorf("failed to start %s: %w", binaryPath, err)
	}

	c := &Client{
		cmd:    cmd,
		stdin:  stdin,
		reader: bufio.NewReaderSize(stdout, 1024*1024),
	}

	var hs proto.HandshakeResponse
	err = c.Call(ctx, "engine.handshake", map[string]any{
		"client_name":      "gramfuzz-orchestrator",
		"protocol_version": proto.ProtocolVersion,
	}, &hs)
	if err != nil {
		_ = c.Close()
		return nil, hs, fmt.Errorf("handshake failed: %w", err)
	}
	if !hs.Compatible {
		_ = c.Close()
		return nil, hs, fmt.Errorf("incompatible protocol version: server=%s client=%s", hs.ProtocolVersion, proto.ProtocolVersion)
	}
	return c, hs, nil
}

// Call executes a single JSON-RPC 2.0 request over stdio.
func (c *Client) Call(_ context.Context, method string, params any, out any) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	id := c.nextID.Add(1)
	req := map[string]any{
		"jsonrpc": proto.JSONRPCVersion,
		"id":      id,
		"method":  method,
		"params":  params,
	}
	b, err := json.Marshal(req)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	if _, err := c.stdin.Write(b); err != nil {
		return err
	}

	line, err := c.reader.ReadBytes('\n')
	if err != nil {
		return fmt.Errorf("reading rpc response for %s: %w", method, err)
	}

	var resp rpcResponse
	if err := json.Unmarshal(line, &resp); err != nil {
		return fmt.Errorf("decoding rpc envelope for %s: %w", method, err)
	}
	if resp.Error != nil {
		return fmt.Errorf("rpc error %d: %s", resp.Error.Code, resp.Error.Message)
	}
	if out != nil && len(resp.Result) > 0 {
		if err := json.Unmarshal(resp.Result, out); err != nil {
			return fmt.Errorf("decoding rpc result for %s: %w", method, err)
		}
	}
	return nil
}

// Close gracefully terminates the subprocess.
func (c *Client) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.stdin != nil {
		_ = c.stdin.Close()
	}
	if c.cmd != nil && c.cmd.Process != nil {
		return c.cmd.Wait()
	}
	return nil
}
