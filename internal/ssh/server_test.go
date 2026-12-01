package ssh

import (
	"context"
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"honeypot/internal/config"
	"honeypot/internal/logger"
	"honeypot/internal/sandbox"

	cryptossh "golang.org/x/crypto/ssh"
)

func TestSSHSessionAndContainment(t *testing.T) {
	dir := t.TempDir()
	cfg := &config.Config{
		Server: config.ServerConfig{SSH:config.SSHConfig{HostKeyFile:filepath.Join(dir,"identity"),PasswordAuth:true,MaxAuthTries:3}},
		Filesystem: config.FilesystemConfig{CreateCommonDirs:true},
		Sandbox: config.SandboxConfig{Enabled:true,MaxSessions:4,SessionTimeout:"10s"},
		Auth: config.AuthConfig{Users:[]config.UserCredential{{Username:"user",Password:"local-test"}}},
		Logging: config.LoggingConfig{
			AuthLog:filepath.Join(dir,"auth"),CommandLog:filepath.Join(dir,"commands"),
			FileLog:filepath.Join(dir,"files"),SessionLog:filepath.Join(dir,"sessions"),
			SecurityLog:filepath.Join(dir,"security"),LogCommands:true,
		},
	}
	events,err:=logger.NewEnhancedLogger(&cfg.Logging)
	if err!=nil {t.Fatal(err)}
	defer events.Close()
	manager:=sandbox.NewManager(&cfg.Sandbox,events)
	defer manager.Shutdown()
	s,err:=NewServer(cfg,events,manager)
	if err!=nil {t.Fatal(err)}
	signer,err:=readHostKey(cfg.Server.SSH.HostKeyFile)
	if err!=nil {t.Fatal(err)}
	listener,err:=net.Listen("tcp","127.0.0.1:0")
	if err!=nil {t.Fatal(err)}
	ctx,cancel:=context.WithCancel(context.Background())
	stopped:=make(chan error,1)
	go func(){stopped<-s.Start(ctx,listener)}()
	defer func(){
		cancel()
		select {
		case err:=<-stopped: if err!=nil {t.Error(err)}
		case <-time.After(3*time.Second): t.Error("SSH did not stop")
		}
	}()
	dial:=func(password string)(*cryptossh.Client,error){
		raw,err:=net.DialTimeout("tcp",listener.Addr().String(),2*time.Second)
		if err!=nil{return nil,err}
		_ = raw.SetDeadline(time.Now().Add(5*time.Second))
		conn,chans,reqs,err:=cryptossh.NewClientConn(raw,listener.Addr().String(),&cryptossh.ClientConfig{
			User:"user",Auth:[]cryptossh.AuthMethod{cryptossh.Password(password)},
			HostKeyCallback:cryptossh.FixedHostKey(signer.PublicKey()),
		})
		if err!=nil{_ = raw.Close();return nil,err}
		return cryptossh.NewClient(conn,chans,reqs),nil
	}
	if client,err:=dial("incorrect");err==nil{client.Close();t.Fatal("invalid credentials accepted")}
	client,err:=dial("local-test")
	if err!=nil{t.Fatal(err)}
	defer client.Close()
	for _,tc:=range []struct{command,want string}{
		{"whoami","user"},
		{"cat /etc/hostname","ubuntu-server"},
		{"pwd","/home/user"},
	}{
		session,err:=client.NewSession()
		if err!=nil{t.Fatal(err)}
		out,err:=session.CombinedOutput(tc.command)
		_ = session.Close()
		if err!=nil || strings.TrimSpace(string(out))!=tc.want{
			t.Fatalf("%s: %q, %v",tc.command,out,err)
		}
	}
	// The listener is a controlled local destination. The server must reject forwarding.
	target,err:=net.Listen("tcp","127.0.0.1:0")
	if err!=nil{t.Fatal(err)}
	defer target.Close()
	if forwarded,err:=client.Dial("tcp",target.Addr().String());err==nil{
		forwarded.Close()
		t.Fatal("outbound forwarding enabled")
	}
	if remote,err:=client.Listen("tcp",fmt.Sprintf("127.0.0.1:%d",0));err==nil{
		remote.Close()
		t.Fatal("remote forwarding enabled")
	}
}
