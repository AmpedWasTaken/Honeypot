package ssh

import (
	"strings"
	"testing"
	"time"

	"honeypot/internal/config"
	"honeypot/internal/filesystem"
)

func TestRelativeListingUsesWorkingDirectory(t *testing.T) {
	tree, err := filesystem.NewFakeFS(&config.FilesystemConfig{CreateCommonDirs:true})
	if err != nil { t.Fatal(err) }
	shell := &FakeShell{fs:tree, currentDir:"/"}
	if result := shell.handleCD([]string{"etc"}); result != "" { t.Fatal(result) }
	if result := shell.handleLS([]string{"."}); !strings.Contains(result,"hostname") { t.Fatal(result) }
	if result := shell.handleCat([]string{"hostname"}); strings.TrimSpace(result)!="ubuntu-server" { t.Fatal(result) }
}

func TestHistoryAndClock(t *testing.T) {
	shell := &FakeShell{history:[]string{"pwd","whoami"}, startedAt:time.Now().UTC()}
	if result := shell.handleHistory(); !strings.Contains(result,"1  pwd") || !strings.Contains(result,"2  whoami") { t.Fatal(result) }
	got, err := time.Parse("Mon Jan _2 15:04:05 MST 2006",shell.handleDate())
	if err != nil || time.Since(got)>2*time.Second { t.Fatalf("date: %v %v",got,err) }
}
