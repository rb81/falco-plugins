// This file runs the SFTPFiles files plugin against a fake host file capability:
// every declared operation delegates to the host-bound capability exactly once
// and answers its acknowledgement, a missing capability is denied, and a
// capability failure fails the call. It lives with the plugin in the registry
// repository but imports falco/internal packages, which a separate module
// cannot do (Go's internal/ rule); tests/run.sh therefore copies this file
// into the pinned falco checkout and FALCO_PLUGIN_SRC_DIR names the directory
// holding the plugin sources.
package bundled

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"falco/internal/pluginrt"
)

// sftpFilesSource reads the plugin's source from the directory the runner names
// in FALCO_PLUGIN_SRC_DIR, where it places each plugin's src/plugin.js as
// <id>.js.
func sftpFilesSource(t *testing.T) string {
	t.Helper()
	dir := os.Getenv("FALCO_PLUGIN_SRC_DIR")
	if dir == "" {
		t.Fatal("FALCO_PLUGIN_SRC_DIR is not set; run this test through tests/run.sh in the registry repository")
	}
	data, err := os.ReadFile(filepath.Join(dir, "sftp-files.js"))
	if err != nil {
		t.Fatalf("read plugin source: %v", err)
	}
	return string(data)
}

// sftpFilesCapability is a fake host file capability: it counts its executions
// and can fail them.
type sftpFilesCapability struct {
	calls int
	err   error
}

// Execute records the call and answers the configured error.
func (c *sftpFilesCapability) Execute(_ context.Context) (json.RawMessage, error) {
	c.calls++
	if c.err != nil {
		return nil, c.err
	}
	return json.RawMessage(`{"ok":true}`), nil
}

var (
	sftpFilesEngine     pluginrt.Engine
	sftpFilesEngineErr  error
	sftpFilesEngineOnce sync.Once
)

// runSFTPFiles calls one plugin operation and returns its output, or the error.
func runSFTPFiles(t *testing.T, cap *sftpFilesCapability, op string) (map[string]any, error) {
	t.Helper()
	sftpFilesEngineOnce.Do(func() {
		sftpFilesEngine, sftpFilesEngineErr = pluginrt.NewWazeroEngine(context.Background(), pluginrt.WazeroConfig{})
	})
	if sftpFilesEngineErr != nil {
		t.Fatal(sftpFilesEngineErr)
	}
	call := pluginrt.Call{
		PluginID: "sftp-files", InstanceID: "i", Code: sftpFilesSource(t), Operation: op,
		Request: map[string]any{"path": "/docs"},
		State:   pluginrt.NewMemoryStateStore(),
		Limits:  pluginrt.Limits{Timeout: 10 * time.Second},
	}
	if cap != nil {
		call.FileOperation = cap
	}
	resp, err := sftpFilesEngine.Call(context.Background(), call)
	if err != nil {
		return nil, err
	}
	var out map[string]any
	if err := json.Unmarshal(resp.Output, &out); err != nil {
		t.Fatalf("output: %v", err)
	}
	return out, nil
}

// sftp-filesOperations are the operations the plugin declares.
var sftpFilesOperations = []string{
	"list_files", "read_file", "search_files", "write_file",
	"replace_file", "move_file", "delete_file",
}

// TestSFTPFilesPluginDelegatesToHost checks that every declared operation
// delegates to the host-bound capability exactly once and answers its
// acknowledgement.
func TestSFTPFilesPluginDelegatesToHost(t *testing.T) {
	cap := &sftpFilesCapability{}
	for _, op := range sftpFilesOperations {
		out, err := runSFTPFiles(t, cap, op)
		if err != nil {
			t.Errorf("%s: %v", op, err)
			continue
		}
		if out["ok"] != true {
			t.Errorf("%s: output %v", op, out)
		}
	}
	if cap.calls != len(sftpFilesOperations) {
		t.Errorf("capability called %d times, want %d", cap.calls, len(sftpFilesOperations))
	}
}

// TestSFTPFilesPluginDeniedWithoutCapability checks that the operations fail
// when the host binds no file capability to the call: the runtime exposes no
// files object at all then, so the plugin's delegation throws and the call
// fails closed.
func TestSFTPFilesPluginDeniedWithoutCapability(t *testing.T) {
	if _, err := runSFTPFiles(t, nil, "list_files"); err == nil {
		t.Error("call without a host capability succeeded")
	}
}

// TestSFTPFilesPluginCapabilityFailure checks that a failing host capability
// fails the call with its error.
func TestSFTPFilesPluginCapabilityFailure(t *testing.T) {
	cap := &sftpFilesCapability{err: errors.New("host refused the operation")}
	_, err := runSFTPFiles(t, cap, "write_file")
	if err == nil || !strings.Contains(err.Error(), "host refused the operation") {
		t.Errorf("expected the capability error, got %v", err)
	}
}
