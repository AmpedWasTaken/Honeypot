package ftp

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"honeypot/internal/config"
	"honeypot/internal/filesystem"
	"honeypot/internal/logger"
	"honeypot/internal/sandbox"
)

type Server struct {
	config         *config.Config
	logger         logger.LoggerInterface
	sandboxManager *sandbox.Manager
	fakeFS         *filesystem.FakeFS
	listener       net.Listener
}

type FTPSession struct {
	conn          net.Conn
	username      string
	clientIP      string
	sessionID     string
	currentDir    string
	passivePort   int
	dataConn      net.Conn
	transferType  string
	authenticated bool
	uploadedFiles []string // Track uploaded files for cleanup
}

func NewServer(cfg *config.Config, logger logger.LoggerInterface, sandboxManager *sandbox.Manager) (*Server, error) {
	// Initialize fake filesystem
	fakeFS, err := filesystem.NewFakeFS(&cfg.Filesystem)
	if err != nil {
		return nil, fmt.Errorf("failed to initialize fake filesystem: %v", err)
	}

	return &Server{
		config:         cfg,
		logger:         logger,
		sandboxManager: sandboxManager,
		fakeFS:         fakeFS,
	}, nil
}

func (s *Server) Start(ctx context.Context) error {
	addr := fmt.Sprintf("%s:%d", s.config.Server.FTP.Host, s.config.Server.FTP.Port)

	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("failed to start FTP server: %v", err)
	}

	s.listener = listener
	s.logger.Info("FTP server listening on ", addr)

	go func() {
		<-ctx.Done()
		s.logger.Info("Stopping FTP server...")
		if err := s.listener.Close(); err != nil {
			s.logger.Error("Error closing FTP server: ", err)
		}
	}()

	for {
		conn, err := s.listener.Accept()
		if err != nil {
			select {
			case <-ctx.Done():
				return nil
			default:
				s.logger.Error("Failed to accept FTP connection: ", err)
				continue
			}
		}

		go s.handleConnection(conn)
	}
}

func (s *Server) handleConnection(conn net.Conn) {
	defer conn.Close()

	clientIP := conn.RemoteAddr().String()
	sessionID := generateFTPSessionID()

	session := &FTPSession{
		conn:          conn,
		clientIP:      clientIP,
		sessionID:     sessionID,
		currentDir:    "/",
		transferType:  "A",
		uploadedFiles: make([]string, 0),
	}

	// Send welcome message
	s.sendResponse(conn, "220 Welcome to Ubuntu FTP server")

	// Handle FTP commands
	for {
		buffer := make([]byte, 1024)
		n, err := conn.Read(buffer)
		if err != nil {
			break
		}

		command := strings.TrimSpace(string(buffer[:n]))
		if command == "" {
			continue
		}

		s.handleCommand(session, command)
	}

	// Clean up uploaded files
	s.cleanupSessionFiles(session)

	// Clean up session
	s.sandboxManager.CloseSession(sessionID)
}

func (s *Server) handleCommand(session *FTPSession, command string) {
	parts := strings.Fields(command)
	if len(parts) == 0 {
		return
	}

	cmd := strings.ToUpper(parts[0])
	args := parts[1:]

	s.logger.LogCommand(session.sessionID, session.clientIP, session.username, command, true, nil)

	switch cmd {
	case "USER":
		s.handleUSER(session, args)
	case "PASS":
		s.handlePASS(session, args)
	case "PWD":
		s.handlePWD(session)
	case "CWD":
		s.handleCWD(session, args)
	case "LIST":
		s.handleLIST(session, args)
	case "NLST":
		s.handleNLST(session, args)
	case "RETR":
		s.handleRETR(session, args)
	case "STOR":
		s.handleSTOR(session, args)
	case "DELE":
		s.handleDELE(session, args)
	case "MKD":
		s.handleMKD(session, args)
	case "RMD":
		s.handleRMD(session, args)
	case "TYPE":
		s.handleTYPE(session, args)
	case "PASV":
		s.handlePASV(session)
	case "PORT":
		s.handlePORT(session, args)
	case "QUIT":
		s.handleQUIT(session)
	case "SYST":
		s.handleSYST(session)
	case "FEAT":
		s.handleFEAT(session)
	case "EPSV":
		s.handleEPSV(session)
	case "NOOP":
		s.handleNOOP(session)
	case "STAT":
		s.handleSTAT(session, args)
	case "SIZE":
		s.handleSIZE(session, args)
	case "MDTM":
		s.handleMDTM(session, args)
	default:
		s.sendResponse(session.conn, "500 Unknown command")
	}
}

func (s *Server) handleUSER(session *FTPSession, args []string) {
	if len(args) == 0 {
		s.sendResponse(session.conn, "501 Syntax error in parameters or arguments")
		return
	}

	session.username = args[0]
	s.sendResponse(session.conn, "331 Password required for "+session.username)
}

func (s *Server) handlePASS(session *FTPSession, args []string) {
	if session.username == "" {
		s.sendResponse(session.conn, "503 Login with USER first")
		return
	}

	password := ""
	if len(args) > 0 {
		password = args[0]
	}

	// Check for valid credentials using config
	success := s.config.ValidateCredentials(session.username, password)

	// Log the attempt for analysis
	s.logger.LogAuthAttempt(session.sessionID, session.clientIP, session.username, "password", success, nil)

	if !success {
		s.sendResponse(session.conn, "530 Login incorrect")
		return
	}

	session.authenticated = true

	// Create sandbox session
	_, err := s.sandboxManager.CreateSession(session.sessionID, session.clientIP, session.username)
	if err != nil {
		s.logger.Error("Failed to create FTP session: ", err)
		s.sendResponse(session.conn, "530 Login incorrect")
		return
	}

	s.logger.LogSession(session.sessionID, session.clientIP, session.username, "FTP session authenticated", true, nil)
	s.sendResponse(session.conn, "230 User "+session.username+" logged in")
}

func (s *Server) handlePWD(session *FTPSession) {
	if !session.authenticated {
		s.sendResponse(session.conn, "530 Please login with USER and PASS")
		return
	}

	s.sendResponse(session.conn, "257 \""+session.currentDir+"\" is the current directory")
}

func (s *Server) handleCWD(session *FTPSession, args []string) {
	if !session.authenticated {
		s.sendResponse(session.conn, "530 Please login with USER and PASS")
		return
	}

	if len(args) == 0 {
		s.sendResponse(session.conn, "501 Syntax error in parameters or arguments")
		return
	}

	newDir := args[0]
	if !strings.HasPrefix(newDir, "/") {
		newDir = session.currentDir + "/" + newDir
	}

	// Clean the path first to handle .. properly
	newDir = filepath.Clean(newDir)

	// Log the path resolution for debugging
	s.logger.LogSession(session.sessionID, session.clientIP, session.username, "PATH_RESOLUTION", true, map[string]interface{}{
		"original_request": args[0],
		"resolved_path":    newDir,
		"current_dir":      session.currentDir,
	})

	// Security: Validate path to prevent directory traversal
	if !s.validatePath(newDir) {
		s.logger.LogSecurityEvent(session.sessionID, session.clientIP, session.username, "PATH_BLOCKED", "warn", map[string]interface{}{
			"requested_path": newDir,
			"current_dir":    session.currentDir,
		})
		s.sendResponse(session.conn, "550 Access denied")
		return
	}

	if s.fakeFS.IsDir(newDir) {
		session.currentDir = newDir
		s.sendResponse(session.conn, "250 Directory successfully changed")
	} else {
		s.sendResponse(session.conn, "550 Failed to change directory")
	}
}

func (s *Server) handleLIST(session *FTPSession, args []string) {
	if !session.authenticated {
		s.sendResponse(session.conn, "530 Please login with USER and PASS")
		return
	}

	path := session.currentDir
	if len(args) > 0 {
		path = args[0]
	}

	if !s.fakeFS.IsDir(path) {
		s.sendResponse(session.conn, "550 Directory not found")
		return
	}

	entries, err := s.fakeFS.ReadDir(path)
	if err != nil {
		s.sendResponse(session.conn, "550 Directory listing failed")
		return
	}

	s.sendResponse(session.conn, "150 Opening ASCII mode data connection for directory listing")

	// Wait a moment for the data connection to be established
	time.Sleep(100 * time.Millisecond)

	// Send directory listing
	var listing strings.Builder
	for _, entry := range entries {
		info, _ := entry.Info()
		perms := "drwxr-xr-x"
		if !entry.IsDir() {
			perms = "-rw-r--r--"
		}
		listing.WriteString(fmt.Sprintf("%s 1 %s %s %d %s %s\n",
			perms, "user", "user", info.Size(),
			info.ModTime().Format("Jan 02 15:04"), entry.Name()))
	}

	s.sendData(session, listing.String())
	s.sendResponse(session.conn, "226 Directory send OK")
}

func (s *Server) handleNLST(session *FTPSession, args []string) {
	if !session.authenticated {
		s.sendResponse(session.conn, "530 Please login with USER and PASS")
		return
	}

	path := session.currentDir
	if len(args) > 0 {
		path = args[0]
	}

	if !s.fakeFS.IsDir(path) {
		s.sendResponse(session.conn, "550 Directory not found")
		return
	}

	entries, err := s.fakeFS.ReadDir(path)
	if err != nil {
		s.sendResponse(session.conn, "550 Directory listing failed")
		return
	}

	s.sendResponse(session.conn, "150 Opening ASCII mode data connection for file list")

	// Wait a moment for the data connection to be established
	time.Sleep(100 * time.Millisecond)

	// Send file names only
	var listing strings.Builder
	for _, entry := range entries {
		listing.WriteString(entry.Name() + "\n")
	}

	s.sendData(session, listing.String())
	s.sendResponse(session.conn, "226 Directory send OK")
}

func (s *Server) handleRETR(session *FTPSession, args []string) {
	if !session.authenticated {
		s.sendResponse(session.conn, "530 Please login with USER and PASS")
		return
	}

	if len(args) == 0 {
		s.sendResponse(session.conn, "501 Syntax error in parameters or arguments")
		return
	}

	filePath := args[0]
	if !strings.HasPrefix(filePath, "/") {
		filePath = session.currentDir + "/" + filePath
	}

	// Security: Validate path to prevent directory traversal
	if !s.validatePath(filePath) {
		s.sendResponse(session.conn, "550 Access denied")
		return
	}

	content, err := s.fakeFS.ReadFile(filePath)
	if err != nil {
		s.sendResponse(session.conn, "550 File not found")
		return
	}

	s.logger.LogFileOperation(session.sessionID, session.clientIP, session.username, "RETR", filePath, int64(len(content)), true, nil)

	s.sendResponse(session.conn, "150 Opening ASCII mode data connection for file transfer")

	// Wait a moment for the data connection to be established
	time.Sleep(100 * time.Millisecond)

	s.sendData(session, string(content))
	s.sendResponse(session.conn, "226 Transfer complete")
}

func (s *Server) handleSTOR(session *FTPSession, args []string) {
	if !session.authenticated {
		s.sendResponse(session.conn, "530 Please login with USER and PASS")
		return
	}

	if len(args) == 0 {
		s.sendResponse(session.conn, "501 Syntax error in parameters or arguments")
		return
	}

	filePath := args[0]
	if !strings.HasPrefix(filePath, "/") {
		filePath = session.currentDir + "/" + filePath
	}

	s.logger.LogFileOperation(session.sessionID, session.clientIP, session.username, "STOR", filePath, 0, true, nil)

	s.sendResponse(session.conn, "150 Opening ASCII mode data connection for file transfer")

	// Wait a moment for the data connection to be established
	time.Sleep(100 * time.Millisecond)

	// Receive the file data from the data connection
	if session.dataConn != nil {
		buffer := make([]byte, 4096)
		var receivedData []byte

		for {
			n, err := session.dataConn.Read(buffer)
			if err != nil || n == 0 {
				break
			}
			receivedData = append(receivedData, buffer[:n]...)
		}

		// Save the file to the current FTP session directory (temporary)
		currentDirPath := filepath.Join(session.currentDir, filepath.Base(filePath))
		if err := s.fakeFS.WriteFileSafe(currentDirPath, receivedData); err != nil {
			s.logger.Error("Failed to save uploaded file: ", err)
			s.sendResponse(session.conn, "550 Failed to save file")
			return
		}

		// Track the uploaded file for cleanup when session ends
		session.uploadedFiles = append(session.uploadedFiles, currentDirPath)

		// Security: Log file type for intelligence gathering (but allow all types)
		if s.isDangerousFile(filePath, receivedData) {
			s.logger.LogSecurityEvent(session.sessionID, session.clientIP, session.username, "DANGEROUS_FILE_UPLOAD", "warn", map[string]interface{}{
				"file_path": filePath,
				"file_size": len(receivedData),
				"reason":    "Potentially dangerous file uploaded",
			})
		}

		// Enhanced logging for intelligence gathering
		s.logger.LogFileOperation(session.sessionID, session.clientIP, session.username, "STOR", filePath, int64(len(receivedData)), true, nil)

		// Log additional metadata
		s.logger.LogSession(session.sessionID, session.clientIP, session.username, "FILE_UPLOAD_DETAILS", true, map[string]interface{}{
			"file_path":        currentDirPath,
			"file_extension":   filepath.Ext(filePath),
			"is_dangerous":     s.isDangerousFile(filePath, receivedData),
			"upload_timestamp": time.Now().Format(time.RFC3339),
		})

		// Create session summary for intelligence gathering
		s.createSessionSummary(session.sessionID, session.clientIP, session.username, filePath, currentDirPath, receivedData)

		// Close the data connection
		session.dataConn.Close()
		session.dataConn = nil
	} else {
		// If no data connection, just log the attempt
		s.logger.LogFileOperation(session.sessionID, session.clientIP, session.username, "STOR", filePath, 0, false, nil)
	}

	s.sendResponse(session.conn, "226 Transfer complete")
}

func (s *Server) handleDELE(session *FTPSession, args []string) {
	if !session.authenticated {
		s.sendResponse(session.conn, "530 Please login with USER and PASS")
		return
	}

	if len(args) == 0 {
		s.sendResponse(session.conn, "501 Syntax error in parameters or arguments")
		return
	}

	filePath := args[0]
	if !strings.HasPrefix(filePath, "/") {
		filePath = session.currentDir + "/" + filePath
	}

	// Actually delete the file
	if err := s.fakeFS.Remove(filePath); err != nil {
		s.logger.Error("Failed to delete file: ", err)
		s.sendResponse(session.conn, "550 Failed to delete file")
		return
	}

	s.logger.LogFileOperation(session.sessionID, session.clientIP, session.username, "DELE", filePath, 0, true, nil)
	s.sendResponse(session.conn, "250 File deleted successfully")
}

func (s *Server) handleMKD(session *FTPSession, args []string) {
	if !session.authenticated {
		s.sendResponse(session.conn, "530 Please login with USER and PASS")
		return
	}

	if len(args) == 0 {
		s.sendResponse(session.conn, "501 Syntax error in parameters or arguments")
		return
	}

	dirPath := args[0]
	if !strings.HasPrefix(dirPath, "/") {
		dirPath = session.currentDir + "/" + dirPath
	}

	// Actually create the directory
	if err := s.fakeFS.CreateDir(dirPath); err != nil {
		s.logger.Error("Failed to create directory: ", err)
		s.sendResponse(session.conn, "550 Failed to create directory")
		return
	}

	// Track the created directory for cleanup when session ends
	session.uploadedFiles = append(session.uploadedFiles, dirPath)

	s.logger.LogFileOperation(session.sessionID, session.clientIP, session.username, "MKD", dirPath, 0, true, nil)
	s.sendResponse(session.conn, "257 Directory created successfully")
}

func (s *Server) handleRMD(session *FTPSession, args []string) {
	if !session.authenticated {
		s.sendResponse(session.conn, "530 Please login with USER and PASS")
		return
	}

	if len(args) == 0 {
		s.sendResponse(session.conn, "501 Syntax error in parameters or arguments")
		return
	}

	dirPath := args[0]
	if !strings.HasPrefix(dirPath, "/") {
		dirPath = session.currentDir + "/" + dirPath
	}

	// Actually remove the directory
	if err := s.fakeFS.Remove(dirPath); err != nil {
		s.logger.Error("Failed to remove directory: ", err)
		s.sendResponse(session.conn, "550 Failed to remove directory")
		return
	}

	s.logger.LogFileOperation(session.sessionID, session.clientIP, session.username, "RMD", dirPath, 0, true, nil)
	s.sendResponse(session.conn, "250 Directory removed successfully")
}

func (s *Server) handleTYPE(session *FTPSession, args []string) {
	if len(args) == 0 {
		s.sendResponse(session.conn, "501 Syntax error in parameters or arguments")
		return
	}

	session.transferType = args[0]
	s.sendResponse(session.conn, "200 Type set to "+args[0])
}

func (s *Server) handlePASV(session *FTPSession) {
	if !session.authenticated {
		s.sendResponse(session.conn, "530 Please login with USER and PASS")
		return
	}

	// Use a random port in the passive range
	port := s.config.Server.FTP.PassivePorts.Start + int(time.Now().UnixNano()%int64(s.config.Server.FTP.PassivePorts.End-s.config.Server.FTP.PassivePorts.Start))
	session.passivePort = int(port)

	// Start passive listener
	listener, err := net.Listen("tcp", fmt.Sprintf(":%d", session.passivePort))
	if err != nil {
		s.sendResponse(session.conn, "425 Can't open data connection")
		return
	}

	go func() {
		conn, err := listener.Accept()
		if err == nil {
			session.dataConn = conn
		}
		listener.Close()
	}()

	// Send PASV response
	ip := "127,0,0,1"
	p1 := session.passivePort / 256
	p2 := session.passivePort % 256
	s.sendResponse(session.conn, fmt.Sprintf("227 Entering Passive Mode (%s,%d,%d)", ip, p1, p2))
}

func (s *Server) handlePORT(session *FTPSession, args []string) {
	if !session.authenticated {
		s.sendResponse(session.conn, "530 Please login with USER and PASS")
		return
	}

	if len(args) == 0 {
		s.sendResponse(session.conn, "501 Syntax error in parameters or arguments")
		return
	}

	// Parse PORT command (not implemented for simplicity)
	s.sendResponse(session.conn, "200 PORT command successful")
}

func (s *Server) handleQUIT(session *FTPSession) {
	s.sendResponse(session.conn, "221 Goodbye")
}

func (s *Server) handleSYST(session *FTPSession) {
	s.sendResponse(session.conn, "215 UNIX Type: L8")
}

func (s *Server) handleFEAT(session *FTPSession) {
	features := []string{
		"211-Features:",
		" PASV",
		" EPSV",
		" SIZE",
		" MDTM",
		" TYPE I",
		" TYPE A",
		"211 End",
	}

	for _, feature := range features {
		s.sendResponse(session.conn, feature)
	}
}

func (s *Server) handleEPSV(session *FTPSession) {
	if !session.authenticated {
		s.sendResponse(session.conn, "530 Please login with USER and PASS")
		return
	}

	// Use a random port in the passive range
	port := s.config.Server.FTP.PassivePorts.Start + int(time.Now().UnixNano()%int64(s.config.Server.FTP.PassivePorts.End-s.config.Server.FTP.PassivePorts.Start))
	session.passivePort = int(port)

	// Start passive listener
	listener, err := net.Listen("tcp", fmt.Sprintf(":%d", session.passivePort))
	if err != nil {
		s.sendResponse(session.conn, "425 Can't open data connection")
		return
	}

	go func() {
		conn, err := listener.Accept()
		if err == nil {
			session.dataConn = conn
		}
		listener.Close()
	}()

	// Send EPSV response
	s.sendResponse(session.conn, fmt.Sprintf("229 Entering Extended Passive Mode (|||%d|)", session.passivePort))
}

func (s *Server) handleNOOP(session *FTPSession) {
	s.sendResponse(session.conn, "200 NOOP command successful")
}

func (s *Server) handleSTAT(session *FTPSession, args []string) {
	if !session.authenticated {
		s.sendResponse(session.conn, "530 Please login with USER and PASS")
		return
	}

	if len(args) == 0 {
		// Server status
		s.sendResponse(session.conn, "211-FTP server status:")
		s.sendResponse(session.conn, " Connected to "+session.clientIP)
		s.sendResponse(session.conn, " Logged in as "+session.username)
		s.sendResponse(session.conn, " TYPE: ASCII")
		s.sendResponse(session.conn, "211 End of status")
	} else {
		// Directory/file status
		path := args[0]
		if !strings.HasPrefix(path, "/") {
			path = session.currentDir + "/" + path
		}

		if s.fakeFS.IsDir(path) {
			entries, err := s.fakeFS.ReadDir(path)
			if err != nil {
				s.sendResponse(session.conn, "450 Directory listing failed")
				return
			}

			s.sendResponse(session.conn, "213-Status of "+path+":")
			for _, entry := range entries {
				info, _ := entry.Info()
				perms := "drwxr-xr-x"
				if !entry.IsDir() {
					perms = "-rw-r--r--"
				}
				s.sendResponse(session.conn, fmt.Sprintf(" %s 1 user user %d %s %s",
					perms, info.Size(), info.ModTime().Format("Jan 02 15:04"), entry.Name()))
			}
			s.sendResponse(session.conn, "213 End of status")
		} else {
			s.sendResponse(session.conn, "450 File not found")
		}
	}
}

func (s *Server) handleSIZE(session *FTPSession, args []string) {
	if !session.authenticated {
		s.sendResponse(session.conn, "530 Please login with USER and PASS")
		return
	}

	if len(args) == 0 {
		s.sendResponse(session.conn, "501 Syntax error in parameters or arguments")
		return
	}

	filePath := args[0]
	if !strings.HasPrefix(filePath, "/") {
		filePath = session.currentDir + "/" + filePath
	}

	content, err := s.fakeFS.ReadFile(filePath)
	if err != nil {
		s.sendResponse(session.conn, "550 File not found")
		return
	}

	s.sendResponse(session.conn, fmt.Sprintf("213 %d", len(content)))
}

func (s *Server) handleMDTM(session *FTPSession, args []string) {
	if !session.authenticated {
		s.sendResponse(session.conn, "530 Please login with USER and PASS")
		return
	}

	if len(args) == 0 {
		s.sendResponse(session.conn, "501 Syntax error in parameters or arguments")
		return
	}

	// For simplicity, return current time
	now := time.Now()
	s.sendResponse(session.conn, fmt.Sprintf("213 %s", now.Format("20060102150405")))
}

func (s *Server) sendResponse(conn net.Conn, message string) {
	conn.Write([]byte(message + "\r\n"))
}

func (s *Server) sendData(session *FTPSession, data string) {
	if session.dataConn != nil {
		session.dataConn.Write([]byte(data))
		session.dataConn.Close()
		session.dataConn = nil
		s.logger.LogFileOperation(session.sessionID, session.clientIP, session.username, "DATA_SEND", "success", int64(len(data)), true, nil)
	} else {
		// If no data connection is available, just log the attempt
		s.logger.LogFileOperation(session.sessionID, session.clientIP, session.username, "DATA_SEND", "no_connection", int64(len(data)), false, nil)
	}
}

func generateFTPSessionID() string {
	return fmt.Sprintf("ftp_%d", time.Now().UnixNano())
}

// Security functions to prevent RCE and dangerous file operations

// isDangerousFile checks if a file is potentially dangerous
func (s *Server) isDangerousFile(filePath string, data []byte) bool {
	// Check for dangerous file extensions
	dangerousExts := []string{".exe", ".bat", ".cmd", ".com", ".scr", ".pif", ".scr", ".vbs", ".js", ".jar", ".war", ".sh", ".ps1", ".py", ".pl", ".rb", ".php", ".asp", ".jsp"}

	ext := strings.ToLower(filepath.Ext(filePath))
	for _, dangerousExt := range dangerousExts {
		if ext == dangerousExt {
			return true
		}
	}

	// Check for executable file signatures (magic bytes)
	executableSignatures := [][]byte{
		{0x4D, 0x5A},             // PE executable (MZ)
		{0x7F, 0x45, 0x4C, 0x46}, // ELF executable
		{0xFE, 0xED, 0xFA, 0xCE}, // Mach-O executable
		{0xFE, 0xED, 0xFA, 0xCF}, // Mach-O executable (64-bit)
		{0xCA, 0xFE, 0xBA, 0xBE}, // Java class file
		{0x50, 0x4B, 0x03, 0x04}, // ZIP/JAR file
	}

	for _, signature := range executableSignatures {
		if len(data) >= len(signature) && bytes.Equal(data[:len(signature)], signature) {
			return true
		}
	}

	// Check for script shebangs
	scriptShebangs := []string{"#!/bin/sh", "#!/bin/bash", "#!/usr/bin/python", "#!/usr/bin/perl", "#!/usr/bin/ruby", "#!/usr/bin/php"}
	content := string(data)
	for _, shebang := range scriptShebangs {
		if strings.HasPrefix(content, shebang) {
			return true
		}
	}

	// Check for suspicious content patterns
	suspiciousPatterns := []string{
		"system(", "exec(", "eval(", "shell_exec(", "passthru(",
		"cmd.exe", "/bin/sh", "/bin/bash", "powershell",
		"wget ", "curl ", "nc ", "netcat", "telnet",
		"rm -rf", "del /f", "format ", "fdisk",
	}

	contentLower := strings.ToLower(content)
	for _, pattern := range suspiciousPatterns {
		if strings.Contains(contentLower, pattern) {
			return true
		}
	}

	return false
}

// createSessionSummary creates a summary file for intelligence gathering
func (s *Server) createSessionSummary(sessionID, clientIP, username, originalPath, quarantinePath string, fileData []byte) {
	// Create session directory
	sessionDir := fmt.Sprintf("logs/sessions/%s", sessionID)
	if err := os.MkdirAll(sessionDir, 0755); err != nil {
		return
	}

	// Create summary file
	summaryFile := fmt.Sprintf("%s/upload_summary.txt", sessionDir)
	file, err := os.OpenFile(summaryFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		return
	}
	defer file.Close()

	// Write summary information
	summary := fmt.Sprintf(`
=== FILE UPLOAD SUMMARY ===
Session ID: %s
Client IP: %s
Username: %s
Original Path: %s
Quarantine Path: %s
File Size: %d bytes
File Extension: %s
Upload Time: %s
Is Dangerous: %t
Content Preview (first 200 chars):
%s
================================

`, sessionID, clientIP, username, originalPath, quarantinePath, len(fileData),
		filepath.Ext(originalPath), time.Now().Format(time.RFC3339),
		s.isDangerousFile(originalPath, fileData),
		string(fileData[:min(200, len(fileData))]))

	file.WriteString(summary)
	file.Sync()
}

// min helper function
func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// validatePath ensures the path is safe and doesn't contain directory traversal
func (s *Server) validatePath(path string) bool {
	// Clean the path to prevent directory traversal
	cleanPath := filepath.Clean(path)

	// Check for malicious directory traversal attempts
	// Allow legitimate parent directory navigation (single ..) but block multiple consecutive ..
	if strings.Contains(cleanPath, "../..") || strings.HasPrefix(cleanPath, "../") {
		return false
	}

	// Allow normal directory navigation within the fake filesystem
	// Only block access to very sensitive system files
	blockedFiles := []string{
		"/etc/passwd", "/etc/shadow", "/etc/hosts", "/etc/hostname",
	}

	// Check if it's trying to access a blocked file (exact match only)
	for _, blocked := range blockedFiles {
		if cleanPath == blocked {
			return false
		}
	}

	// Allow access to most directories for normal FTP navigation
	// Only block very sensitive system directories that could cause issues
	blockedDirs := []string{
		"/proc/", "/sys/", "/dev/", "/boot/",
	}

	for _, blocked := range blockedDirs {
		if strings.HasPrefix(cleanPath, blocked) {
			return false
		}
	}

	// Allow access to all other directories and files
	return true
}

// cleanupSessionFiles removes all files and directories created/modified during the session
func (s *Server) cleanupSessionFiles(session *FTPSession) {
	if len(session.uploadedFiles) == 0 {
		return
	}

	s.logger.LogSession(session.sessionID, session.clientIP, session.username, "SESSION_CLEANUP", true, map[string]interface{}{
		"files_to_cleanup": len(session.uploadedFiles),
		"files":            session.uploadedFiles,
	})

	for _, filePath := range session.uploadedFiles {
		if err := s.fakeFS.Remove(filePath); err != nil {
			s.logger.Error("Failed to cleanup session file: ", err)
		} else {
			s.logger.LogFileOperation(session.sessionID, session.clientIP, session.username, "CLEANUP", filePath, 0, true, nil)
		}
	}

	s.logger.LogSession(session.sessionID, session.clientIP, session.username, "SESSION_CLEANUP_COMPLETE", true, map[string]interface{}{
		"cleaned_files": len(session.uploadedFiles),
	})
}
