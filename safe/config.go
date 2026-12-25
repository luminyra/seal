package safe

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
)

// Config is the setting of a service that keeps others' secrets sealed in its
// database: the key that seals, and those before it. Its tags are those of
// github.com/luminyra/conf.
type Config struct {
	// Key is the current 32-byte key, base64, as GenerateKey makes it. KeyFile
	// names a file to read it from instead, and wins when both are set.
	Key     string `toml:"key" env:"KEY" secret:"true"`
	KeyFile string `toml:"key_file" env:"KEY_FILE"`
	// KeyID names the current key in sealed values, and defaults to "1".
	KeyID string `toml:"key_id" env:"KEY_ID" default:"1"`
	// Previous are the keys before a rotation, by ID, so that what they sealed
	// still opens. Keyring.ResealStringStrict seals it again with the current key.
	Previous map[string]string `toml:"previous" secret:"true"`
}

// Keyring returns the keys: the current one seals, and it and the previous
// ones open. An error starts with the name of the setting at fault, such as
// "key_file: ", and never holds a key.
func (c Config) Keyring() (*Keyring, error) {
	id := c.KeyID
	if id == "" {
		id = "1"
	}
	name, raw := "key", c.Key
	if c.KeyFile != "" {
		data, err := os.ReadFile(c.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("key_file: %w", err)
		}
		name, raw = "key_file", string(data)
	}
	if strings.TrimSpace(raw) == "" {
		if name == "key_file" {
			return nil, errors.New("key_file: the file is empty")
		}
		return nil, errors.New("key: is required")
	}
	key, err := ParseKey(raw)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	keys := []Key{{ID: id, Secret: key}}
	ring, err := NewKeyring(keys...)
	if err != nil {
		return nil, fmt.Errorf("key_id: %w", err)
	}
	for _, old := range slices.Sorted(maps.Keys(c.Previous)) {
		if old == id {
			return nil, fmt.Errorf("previous.%s: has the ID of the current key; give the new key another key_id", old)
		}
		k, err := ParseKey(c.Previous[old])
		if err != nil {
			return nil, fmt.Errorf("previous.%s: %w", old, err)
		}
		keys = append(keys, Key{ID: old, Secret: k})
		if ring, err = NewKeyring(keys...); err != nil {
			return nil, fmt.Errorf("previous.%s: %w", old, err)
		}
	}
	return ring, nil
}
