package ftp

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"honeypot/internal/config"
	"honeypot/internal/logger"
	"honeypot/internal/sandbox"
)

func TestReadOnlyProtocolAndPasswordRedaction(t *testing.T) {
	dir := t.TempDir()
	cfg := &config.Config{
		Sandbox:config.SandboxConfig{Enabled:true,MaxSessions:2,SessionTimeout:"5s"},
		Filesystem:config.FilesystemConfig{CreateCommonDirs:true},
		Auth:config.AuthConfig{Users:[]config.UserCredential{{Username:"admin",Password:"decoy-test"}}},
		Logging:config.LoggingConfig{LogCommands:true,LogFileOps:true,AuthLog:filepath.Join(dir,"auth"),CommandLog:filepath.Join(dir,"commands"),FileLog:filepath.Join(dir,"files"),SessionLog:filepath.Join(dir,"sessions"),SecurityLog:filepath.Join(dir,"security")},
	}
	events,err:=logger.NewEnhancedLogger(&cfg.Logging); if err!=nil {t.Fatal(err)}
	defer events.Close()
	manager:=sandbox.NewManager(&cfg.Sandbox,events); defer manager.Shutdown()
	s,err:=NewServer(cfg,events,manager); if err!=nil {t.Fatal(err)}
	l,err:=net.Listen("tcp","127.0.0.1:0"); if err!=nil {t.Fatal(err)}
	ctx,cancel:=context.WithCancel(context.Background())
	stopped:=make(chan error,1)
	go func(){stopped<-s.Start(ctx,l)}()
	defer func(){cancel(); select{case err:=<-stopped: if err!=nil {t.Error(err)}; case <-time.After(3*time.Second):t.Error("server did not stop")}}()
	conn,err:=net.Dial("tcp",l.Addr().String()); if err!=nil {t.Fatal(err)}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(4*time.Second))
	reader:=bufio.NewReader(conn)
	expect:=func(code string){t.Helper(); line,err:=reader.ReadString('\n');if err!=nil||!strings.HasPrefix(line,code+" "){t.Fatalf("expected %s, got %q (%v)",code,line,err)}}
	send:=func(cmd,code string){t.Helper(); if _,err:=fmt.Fprintf(conn,"%s\r\n",cmd);err!=nil{t.Fatal(err)};expect(code)}
	expect("220")
	send("PWD","530")
	send("USER admin","331")
	send("PASS not-a-real-secret","530")
	send("PASS decoy-test","230")
	send("PWD","257")
	send("STOR file.bin","550")
	send("DELE /etc/hostname","550")
	send("PORT 127,0,0,1,1,1","502")
	send("QUIT","221")
	data,err:=os.ReadFile(cfg.Logging.CommandLog);if err!=nil {t.Fatal(err)}
	if strings.Contains(string(data),"not-a-real-secret")||strings.Contains(string(data),"decoy-test"){t.Fatal("password logged")}
	if !strings.Contains(string(data),"[REDACTED]"){t.Fatal("missing redaction")}
}
