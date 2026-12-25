package safe

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestConfigKeyring(t *testing.T) {
	oldKey, newKey := GenerateKey(), GenerateKey()
	path := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(path, []byte(newKey+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	before, err := Config{Key: oldKey}.Keyring()
	if err != nil {
		t.Fatal(err)
	}
	sealed := before.SealString("a secret", "owner")
	if !strings.Contains(sealed, ":1:") {
		t.Errorf("sealed without the default key ID: %s", sealed)
	}
	// The file wins over the key beside it.
	after, err := Config{Key: oldKey, KeyFile: path, KeyID: "2", Previous: map[string]string{"1": oldKey}}.Keyring()
	if err != nil {
		t.Fatal(err)
	}
	if got, err := after.OpenString(sealed, "owner"); err != nil || got != "a secret" {
		t.Errorf("the previous key opened %q, %v", got, err)
	}
	again := after.SealString("a secret", "owner")
	if !strings.Contains(again, ":2:") {
		t.Errorf("sealed with another key than the current one: %s", again)
	}
	if _, err := before.OpenString(again, "owner"); err == nil {
		t.Error("the old key opened what the new one sealed")
	}
}

func TestConfigKeyringErrors(t *testing.T) {
	key := GenerateKey()
	empty := filepath.Join(t.TempDir(), "empty")
	if err := os.WriteFile(empty, []byte("\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name, field string
		config      Config
	}{
		{"no key", "key: ", Config{KeyID: "1"}},
		{"short key", "key: ", Config{Key: "hunter2hunter2"}},
		{"no file", "key_file: ", Config{Key: key, KeyFile: empty + "x"}},
		{"empty file", "key_file: ", Config{KeyFile: empty}},
		{"key ID", "key_id: ", Config{Key: key, KeyID: "a:b"}},
		{"previous key", "previous.0: ", Config{Key: key, Previous: map[string]string{"0": "hunter2hunter2"}}},
		{"previous ID", "previous.a:b: ", Config{Key: key, Previous: map[string]string{"a:b": key}}},
		{"same key", "previous.0: ", Config{Key: key, Previous: map[string]string{"0": key}}},
		{"same ID", "previous.1: ", Config{Key: key, Previous: map[string]string{"1": key}}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := tt.config.Keyring()
			if err == nil || !strings.HasPrefix(err.Error(), tt.field) {
				t.Fatalf("Keyring() = %v, want an error of %s", err, tt.field)
			}
			if strings.Contains(err.Error(), "hunter2") || strings.Contains(err.Error(), key) {
				t.Errorf("the error holds a key: %v", err)
			}
		})
	}
}
