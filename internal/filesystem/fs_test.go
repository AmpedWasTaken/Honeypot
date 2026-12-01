package filesystem

import (
	"os"
	"path/filepath"
	"testing"

	"honeypot/internal/config"
)

func TestSyntheticFilesystemNeverTouchesConfiguredRoot(t *testing.T) {
	root := t.TempDir()
	sentinel := filepath.Join(root, "sentinel.txt")
	if err := os.WriteFile(sentinel, []byte("host-only"), 0600); err != nil { t.Fatal(err) }
	tree, err := NewFakeFS(&config.FilesystemConfig{RootPath:root, CreateCommonDirs:true})
	if err != nil { t.Fatal(err) }
	if !tree.IsDir("/") || !tree.IsDir("/etc") { t.Fatal("missing virtual directories") }
	if _, err := tree.ReadFile("/etc/hostname"); err != nil { t.Fatal(err) }
	for _, name := range []string{sentinel, "../../sentinel.txt", "C:\\Windows\\win.ini", "/etc/hostname\x00"} {
		if _, err := tree.ReadFile(name); err == nil { t.Fatalf("unexpected access: %q", name) }
	}
	data, err := os.ReadFile(sentinel)
	if err != nil || string(data) != "host-only" { t.Fatalf("host file modified: %q %v",data,err) }
}

func TestVirtualPathNormalization(t *testing.T) {
	tree, err := NewFakeFS(&config.FilesystemConfig{CreateCommonDirs:true})
	if err != nil { t.Fatal(err) }
	a, err := tree.ReadFile("/etc/hostname"); if err != nil { t.Fatal(err) }
	b, err := tree.ReadFile("/../../etc/./hostname"); if err != nil { t.Fatal(err) }
	if string(a) != string(b) { t.Fatal("path did not remain rooted") }
}
