package ftp

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"honeypot/internal/config"
	"honeypot/internal/filesystem"
	"honeypot/internal/logger"
	"honeypot/internal/sandbox"
)

const transferTimeout = 10 * time.Second

type Server struct {
	config *config.Config
	logger logger.LoggerInterface
	sessions *sandbox.Manager
	fs *filesystem.FakeFS
	timeout time.Duration
}

type session struct {
	conn net.Conn
	id, peer, user, cwd string
	authenticated bool
	passive *net.TCPListener
}

func NewServer(cfg *config.Config, log logger.LoggerInterface, sessions *sandbox.Manager) (*Server, error) {
	tree, err := filesystem.NewFakeFS(&cfg.Filesystem)
	if err != nil { return nil, err }
	timeout, err := time.ParseDuration(cfg.Sandbox.SessionTimeout)
	if err != nil { return nil, err }
	return &Server{config:cfg, logger:log, sessions:sessions, fs:tree, timeout:timeout}, nil
}

func (s *Server) Start(ctx context.Context, listener net.Listener) error {
	var wg sync.WaitGroup
	defer wg.Wait()
	done := make(chan struct{})
	defer close(done)
	go func() {
		select { case <-ctx.Done(): _ = listener.Close(); case <-done: }
	}()
	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil { return nil }
			return err
		}
		wg.Add(1)
		go func() { defer wg.Done(); s.handle(ctx, conn) }()
	}
}

func (s *Server) handle(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	done := make(chan struct{})
	defer close(done)
	go func() {
		select { case <-ctx.Done(): _ = conn.Close(); case <-done: }
	}()
	c := &session{conn:conn, id:fmt.Sprintf("ftp_%d", time.Now().UnixNano()), peer:conn.RemoteAddr().String(), cwd:"/"}
	defer s.sessions.CloseSession(c.id)
	defer c.closePassive()
	// An absolute lifetime bounds idle and pre-authentication connections.
	_ = conn.SetDeadline(time.Now().Add(s.timeout))
	c.reply("220 Ubuntu FTP server")
	scanner := bufio.NewScanner(conn)
	scanner.Buffer(make([]byte, 1024), 4096)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" { continue }
		if strings.ContainsAny(line, "\r\n\x00") { c.reply("500 Invalid command"); return }
		parts := strings.Fields(line)
		cmd := strings.ToUpper(parts[0])
		arg := strings.TrimSpace(line[len(parts[0]):])
		// Never record submitted passwords, even when authentication fails.
		record := line
		if cmd == "PASS" || cmd == "ACCT" { record = cmd + " [REDACTED]" }
		s.logger.LogCommand(c.id, c.peer, c.user, record, true, nil)
		if c.authenticated { s.sessions.UpdateSessionActivity(c.id) }
		switch cmd {
		case "QUIT": c.reply("221 Goodbye"); return
		case "USER":
			if c.authenticated { c.reply("503 Already logged in"); continue }
			if arg == "" || len(arg) > 128 { c.reply("501 Invalid user"); continue }
			c.user = arg
			c.reply("331 Password required")
		case "PASS":
			if c.authenticated || c.user == "" { c.reply("503 Login with USER first"); continue }
			success := s.config.ValidateCredentials(c.user, arg)
			var tracked *sandbox.Session
			if success {
				var err error
				tracked, err = s.sessions.CreateSession(c.id, c.peer, c.user)
				success = err == nil
			}
			s.logger.LogAuthAttempt(c.id,c.peer,c.user,"password",success,nil)
			if !success { c.reply("530 Login incorrect"); continue }
			c.authenticated = true
			go func() {
				select { case <-tracked.Context.Done(): _ = conn.Close(); case <-done: }
			}()
			c.reply("230 Logged in")
		case "SYST": c.reply("215 UNIX Type: L8")
		case "FEAT": c.reply("211-Features:\r\n EPSV\r\n PASV\r\n SIZE\r\n MDTM\r\n211 End")
		case "NOOP": c.reply("200 OK")
		default:
			if !c.authenticated { c.reply("530 Login required"); continue }
			s.command(c, cmd, arg)
		}
	}
}

func (s *Server) command(c *session, cmd, arg string) {
	target := arg
	if !strings.HasPrefix(target,"/") { target = path.Join(c.cwd,target) }
	switch cmd {
	case "PWD": c.reply(fmt.Sprintf("257 %q", c.cwd))
	case "CWD", "CDUP":
		if cmd == "CDUP" { target = path.Dir(c.cwd) }
		if !s.fs.IsDir(target) { c.reply("550 Directory not found"); return }
		c.cwd = path.Clean(target)
		c.reply("250 Directory changed")
	case "TYPE":
		if arg != "A" && arg != "I" { c.reply("504 Unsupported type"); return }
		c.reply("200 Type set")
	case "PASV", "EPSV":
		s.openPassive(c, cmd == "EPSV")
	case "PORT", "EPRT": c.reply("502 Active mode disabled")
	case "LIST", "NLST":
		if arg == "" || strings.HasPrefix(arg, "-") { target = c.cwd }
		entries, err := s.fs.ReadDir(target)
		if err != nil { c.reply("550 Directory not found"); return }
		var listing strings.Builder
		for _, entry := range entries {
			info, err := entry.Info(); if err != nil { continue }
			if cmd == "NLST" { fmt.Fprintln(&listing, entry.Name()); continue }
			mode := "-r--r--r--"; if entry.IsDir() { mode = "dr-xr-xr-x" }
			fmt.Fprintf(&listing,"%s 1 user user %d Jan 15 2024 %s\r\n",mode,info.Size(),entry.Name())
		}
		s.transfer(c, []byte(listing.String()))
	case "RETR":
		data, err := s.fs.ReadFile(target)
		if err != nil { c.reply("550 File not found"); return }
		ok := s.transfer(c, data)
		s.logger.LogFileOperation(c.id,c.peer,c.user,"RETR",target,int64(len(data)),ok,nil)
	case "SIZE", "MDTM":
		info, err := s.fs.Stat(target)
		if err != nil || info.IsDir() { c.reply("550 File not found"); return }
		if cmd == "SIZE" { c.reply("213 "+strconv.FormatInt(info.Size(),10)) } else { c.reply("213 "+info.ModTime().UTC().Format("20060102150405")) }
	case "STOR", "APPE", "STOU", "DELE", "MKD", "RMD", "RNFR", "RNTO":
		c.closePassive()
		s.logger.LogFileOperation(c.id,c.peer,c.user,cmd,target,0,false,nil)
		c.reply("550 Read-only filesystem")
	default: c.reply("502 Command not implemented")
	}
}

func (s *Server) openPassive(c *session, extended bool) {
	c.closePassive()
	local, ok := c.conn.LocalAddr().(*net.TCPAddr)
	if !ok { c.reply("425 No local address"); return }
	if !extended && local.IP.To4() == nil { c.reply("522 Use EPSV"); return }
	ports := s.config.Server.FTP.PassivePorts
	for port := ports.Start; port <= ports.End; port++ {
		l, err := net.ListenTCP("tcp", &net.TCPAddr{IP:local.IP,Port:port})
		if err != nil { continue }
		c.passive = l
		_ = l.SetDeadline(time.Now().Add(transferTimeout))
		if extended { c.reply(fmt.Sprintf("229 Entering Extended Passive Mode (|||%d|)",port)) } else {
			ip := strings.ReplaceAll(local.IP.To4().String(),".",",")
			c.reply(fmt.Sprintf("227 Entering Passive Mode (%s,%d,%d)",ip,port/256,port%256))
		}
		return
	}
	c.reply("425 No passive ports available")
}

func (s *Server) transfer(c *session, data []byte) bool {
	if c.passive == nil { c.reply("425 Use PASV or EPSV first"); return false }
	defer c.closePassive()
	c.reply("150 Opening data connection")
	conn, err := c.passive.AcceptTCP()
	if err != nil { c.reply("425 Data connection unavailable"); return false }
	defer conn.Close()
	control, ok := c.conn.RemoteAddr().(*net.TCPAddr)
	peer, peerOK := conn.RemoteAddr().(*net.TCPAddr)
	if !ok || !peerOK || !control.IP.Equal(peer.IP) {
		c.reply("425 Data peer mismatch"); return false
	}
	_ = conn.SetWriteDeadline(time.Now().Add(transferTimeout))
	n, err := conn.Write(data)
	if err != nil || n != len(data) { c.reply("426 Transfer aborted"); return false }
	_ = conn.Close()
	c.reply("226 Transfer complete")
	return true
}
func (c *session) closePassive() {
	if c.passive != nil { _ = c.passive.Close(); c.passive = nil }
}
func (c *session) reply(message string) { _, _ = fmt.Fprint(c.conn,message+"\r\n") }
