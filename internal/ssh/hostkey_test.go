package ssh

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestHostKeySurvivesRestart(t *testing.T) {
	name := filepath.Join(t.TempDir(), "identity", "host_key")
	first, err := loadOrCreateHostKey(name)
	if err != nil { t.Fatal(err) }
	second, err := loadOrCreateHostKey(name)
	if err != nil { t.Fatal(err) }
	if !bytes.Equal(first.PublicKey().Marshal(), second.PublicKey().Marshal()) {
		t.Fatal("host identity changed")
	}
	other, err := loadOrCreateHostKey(filepath.Join(t.TempDir(), "host_key"))
	if err != nil { t.Fatal(err) }
	if bytes.Equal(first.PublicKey().Marshal(), other.PublicKey().Marshal()) {
		t.Fatal("identities shared between deployments")
	}
}

func TestCorruptHostKeyIsNotReplaced(t *testing.T) {
	name := filepath.Join(t.TempDir(), "host_key")
	if err := os.WriteFile(name, []byte("invalid key"), 0600); err != nil { t.Fatal(err) }
	if _, err := loadOrCreateHostKey(name); err == nil { t.Fatal("accepted corrupt key") }
	data, err := os.ReadFile(name)
	if err != nil || string(data) != "invalid key" { t.Fatal("key was replaced") }
}
