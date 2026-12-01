package ssh

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"

	cryptossh "golang.org/x/crypto/ssh"
)

func loadOrCreateHostKey(name string) (cryptossh.Signer, error) {
	if name == "" { return nil, fmt.Errorf("empty host key path") }
	if signer, err := readHostKey(name); !errors.Is(err, os.ErrNotExist) {
		return signer, err
	}
	if err := os.MkdirAll(filepath.Dir(name), 0700); err != nil { return nil, err }
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil { return nil, err }
	der, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil { return nil, err }
	data := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	tmp, err := os.CreateTemp(filepath.Dir(name), ".hostkey-*")
	if err != nil { return nil, err }
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil { _ = tmp.Close(); return nil, err }
	if err := tmp.Sync(); err != nil { _ = tmp.Close(); return nil, err }
	if err := tmp.Close(); err != nil { return nil, err }

	// Publish only a complete key; never replace an existing identity.
	if err := os.Link(tmp.Name(), name); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, err
	}
	return readHostKey(name)
}

func readHostKey(name string) (cryptossh.Signer, error) {
	info, err := os.Lstat(name)
	if err != nil { return nil, err }
	if !info.Mode().IsRegular() || info.Size() > 64*1024 {
		return nil, fmt.Errorf("invalid host key file")
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() & 0077 != 0 {
		return nil, fmt.Errorf("host key permissions must be private")
	}
	data, err := os.ReadFile(name)
	if err != nil { return nil, err }
	return cryptossh.ParsePrivateKey(data)
}
