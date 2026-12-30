// This file checks the STT (Local) plugin's declaration against the files
// that ship with it in the registry: the engine order (Moonshine first, as
// the recommended default), the engine setting the instance uses to pick an
// engine, and that each engine's module pin matches the SHA-256 and size of
// the module file in src/, so a stale pin cannot ship.
//
// The tests live with the plugin in the registry repository but import
// falco/internal packages, which a separate module cannot do (Go's
// internal/ rule). tests/run.sh therefore copies this file and the plugin
// source into a falco checkout at the pinned ref and runs go test there;
// FALCO_PLUGIN_SRC_DIR names the directory holding the plugin sources.
package voice

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"falco/internal/pluginmeta"
)

// sttLocalFile reads one file of the plugin's src/ directory from the
// directory the runner names in FALCO_PLUGIN_SRC_DIR, where it copies the
// whole src/ directory to <id>/.
func sttLocalFile(t *testing.T, name string) []byte {
	t.Helper()
	dir := os.Getenv("FALCO_PLUGIN_SRC_DIR")
	if dir == "" {
		t.Fatal("FALCO_PLUGIN_SRC_DIR is not set; run this test through tests/run.sh in the registry repository")
	}
	data, err := os.ReadFile(filepath.Join(dir, "stt-local", name))
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	return data
}

// sttLocalMeta parses the plugin's front matter.
func sttLocalMeta(t *testing.T) *pluginmeta.Metadata {
	t.Helper()
	meta, err := pluginmeta.Parse(strings.NewReader(string(sttLocalFile(t, "plugin.js"))))
	if err != nil {
		t.Fatalf("parse plugin metadata: %v", err)
	}
	return meta
}

// TestSTTLocalDeclaresEngines checks the shape of the declaration: an stt
// browser plugin with the engine setting, Moonshine listed first, and the
// plugin marked as the recommended choice for its kind.
func TestSTTLocalDeclaresEngines(t *testing.T) {
	meta := sttLocalMeta(t)
	if meta.ID != "stt-local" || meta.Adapter != "voice" {
		t.Fatalf("unexpected identity: id %q adapter %q", meta.ID, meta.Adapter)
	}
	v := meta.Voice
	if v == nil {
		t.Fatal("no voice declaration")
	}
	if v.Kind != "stt" || v.Runtime != "browser" {
		t.Errorf("kind %q runtime %q, want stt browser", v.Kind, v.Runtime)
	}
	if !v.Recommended {
		t.Error("the plugin is not marked recommended for its kind")
	}
	if v.EngineSetting != "engine" {
		t.Errorf("engine setting %q, want %q", v.EngineSetting, "engine")
	}
	var ids []string
	for _, e := range v.Engines {
		ids = append(ids, e.ID)
	}
	if strings.Join(ids, ",") != "moonshine,whisper" {
		t.Errorf("engines %v, want [moonshine whisper] in that order", ids)
	}
	// The engine setting must be declared as an enum of exactly the engine
	// ids, so the settings page can offer the choice.
	var enum *pluginmeta.Setting
	for i := range meta.Settings {
		if meta.Settings[i].Name == v.EngineSetting {
			enum = &meta.Settings[i]
		}
	}
	if enum == nil {
		t.Fatalf("no setting named %q", v.EngineSetting)
	}
	if enum.Type != "enum" || strings.Join(enum.Options, ",") != "moonshine,whisper" {
		t.Errorf("engine setting is %q with options %v, want an enum of the engine ids", enum.Type, enum.Options)
	}
}

// TestSTTLocalModulePinsMatchFiles checks that every engine's module pin
// matches the SHA-256 and size of the module file that ships in src/.
func TestSTTLocalModulePinsMatchFiles(t *testing.T) {
	meta := sttLocalMeta(t)
	if meta.Voice == nil || len(meta.Voice.Engines) == 0 {
		t.Fatal("no engines declared")
	}
	for _, e := range meta.Voice.Engines {
		name := "module-" + e.ID + ".js"
		data := sttLocalFile(t, name)
		sum := fmt.Sprintf("%x", sha256.Sum256(data))
		if e.Module.SHA256 != sum {
			t.Errorf("engine %s pins sha256 %s, but %s hashes to %s", e.ID, e.Module.SHA256, name, sum)
		}
		if e.Module.Size != int64(len(data)) {
			t.Errorf("engine %s pins size %d, but %s is %d bytes", e.ID, e.Module.Size, name, len(data))
		}
	}
}
