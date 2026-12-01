package config

import (
	"os"
	"path/filepath"
	"testing"
)

func loadYAML(t *testing.T, data string) (*Config, error) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(p, []byte(data),0600); err != nil { t.Fatal(err) }
	return Load(p)
}

func TestSafeDefaultsAndIndependentLoads(t *testing.T) {
	a, err := loadYAML(t,"server:\n  ssh:\n    port: 4222\n"); if err != nil { t.Fatal(err) }
	b, err := loadYAML(t,"{}\n"); if err != nil { t.Fatal(err) }
	if a.Server.SSH.Port != 4222 || b.Server.SSH.Port != 2222 { t.Fatal("config state leaked") }
	if b.Server.SSH.Host != "127.0.0.1" || b.Server.FTP.Host != "127.0.0.1" { t.Fatal("unsafe default bind") }
}

func TestRejectInvalidSettings(t *testing.T) {
	for _, data := range []string{
		"server:\n  ssh:\n    port: -1\n",
		"server:\n  ftp:\n    max_connections: 0\n",
		"sandbox:\n  max_sessions: 0\n",
		"sandbox:\n  session_timeout: nonsense\n",
		"server:\n  ssh:\n    port: 2121\n",
		"unknown_field: true\n",
	} {
		if _, err := loadYAML(t,data); err == nil { t.Fatalf("accepted invalid config %q",data) }
	}
}
