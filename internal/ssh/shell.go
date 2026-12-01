package ssh

import (
	"fmt"
	"path"
	"strings"
	"time"

	"honeypot/internal/filesystem"
	"honeypot/internal/logger"
	"honeypot/internal/sandbox"

	"github.com/gliderlabs/ssh"
)

type FakeShell struct {
	fs             *filesystem.FakeFS
	logger         logger.LoggerInterface
	sessionID      string
	clientIP       string
	username       string
	sandboxManager *sandbox.Manager
	currentDir     string
	windowWidth    int
	windowHeight   int
	startedAt time.Time
	history []string
}

func NewFakeShell(fs *filesystem.FakeFS, logger logger.LoggerInterface, sessionID, clientIP, username string, sandboxManager *sandbox.Manager) *FakeShell {
	// Set appropriate home directory based on username
	homeDir := "/home/" + username
	if username == "root" {
		homeDir = "/root"
	}

	return &FakeShell{
		fs:             fs,
		logger:         logger,
		sessionID:      sessionID,
		clientIP:       clientIP,
		username:       username,
		sandboxManager: sandboxManager,
		currentDir:     homeDir,
		windowWidth:    80,
		windowHeight:   24,
		startedAt: time.Now().UTC(),
	}
}

func (s *FakeShell) Run(sess ssh.Session) {
	// Clear screen and send welcome message
	sess.Write([]byte("\033[2J\033[H")) // Clear screen and move cursor to top
	sess.Write([]byte("Welcome to Ubuntu 20.04.6 LTS (GNU/Linux 5.4.0-74-generic x86_64)\n"))
	sess.Write([]byte(" * Documentation:  https://help.ubuntu.com\n"))
	sess.Write([]byte(" * Management:     https://landscape.canonical.com\n"))
	sess.Write([]byte(" * Support:        https://ubuntu.com/advantage\n\n"))
	sess.Write([]byte("\n"))

	// Log that shell is starting
	s.logger.Info("Shell started for session: ", s.sessionID)

	// Use a line-based approach for input
	var lineBuffer strings.Builder
	buffer := make([]byte, 1) // Read one character at a time

	for {
		// Display prompt
		prompt := s.getPrompt()
		sess.Write([]byte(prompt))

		// Read input character by character until we get a newline
		lineBuffer.Reset()
		for {
			_, err := sess.Read(buffer)
			if err != nil {
				s.logger.Error("Error reading input: ", err)
				return
			}

			char := buffer[0]

			// Handle backspace
			if char == 127 || char == 8 { // Backspace or DEL
				if lineBuffer.Len() > 0 {
					// Remove last character by rebuilding the string
					current := lineBuffer.String()
					lineBuffer.Reset()
					lineBuffer.WriteString(current[:len(current)-1])
					sess.Write([]byte("\b \b")) // Erase character
				}
				continue
			}

			// Handle newline (Enter key)
			if char == '\n' || char == '\r' {
				sess.Write([]byte("\n")) // Echo the newline
				break
			}

			// Handle Ctrl+C
			if char == 3 {
				sess.Write([]byte("^C\n"))
				lineBuffer.Reset()
				break
			}

			if lineBuffer.Len() >= 4096 { return }

			// Add character to buffer and echo it
			lineBuffer.WriteByte(char)
			sess.Write([]byte{char})
		}

		command := strings.TrimSpace(lineBuffer.String())
		

		if command == "" {
			continue
		}

		// Handle special commands
		if command == "exit" || command == "logout" {
			sess.Write([]byte("logout\n"))
			break
		}

		// Execute command
		result := s.ExecuteCommand(command)
		if result != "" {
			sess.Write([]byte(result + "\n"))
		}
	}

	s.logger.Info("Shell ended for session: ", s.sessionID)
}

func (s *FakeShell) ExecuteCommand(command string) string {
	if len(command) > 4096 { return "command too long" }
	if strings.TrimSpace(command) == "" { return "" }
	if len(s.history) == 128 { copy(s.history, s.history[1:]); s.history = s.history[:127] }
	s.history = append(s.history, command)
	s.sandboxManager.AddCommand(s.sessionID, command)
	s.logger.LogCommand(s.sessionID, s.clientIP, s.username, command, true, nil)

	parts := strings.Fields(command)
	if len(parts) == 0 {
		return ""
	}

	cmd := parts[0]
	args := parts[1:]

	// Security: Block execution attempts
	if s.isExecutionAttempt(cmd, args) {
		s.logger.LogSecurityEvent(s.sessionID, s.clientIP, s.username, "EXECUTION_BLOCKED", "warn", map[string]interface{}{
			"command": command,
			"reason":  "File execution blocked for security",
		})
		return fmt.Sprintf("bash: %s: execution blocked for security reasons", cmd)
	}

	switch cmd {
	case "pwd":
		return s.currentDir
	case "ls":
		return s.handleLS(args)
	case "cd":
		return s.handleCD(args)
	case "cat":
		return s.handleCat(args)
	case "whoami":
		return s.username
	case "id":
		return s.handleID()
	case "ps":
		return s.handlePS()
	case "uname":
		return s.handleUname(args)
	case "df":
		return s.handleDF()
	case "free":
		return s.handleFree()
	case "uptime":
		return s.handleUptime()
	case "history":
		return s.handleHistory()
	case "clear":
		return "\033[2J\033[H" // Clear screen
	case "cls":
		return "\033[2J\033[H" // Clear screen (Windows style)
	case "date":
		return s.handleDate()
	case "who":
		return s.handleWho()
	case "w":
		return s.handleW()
	case "sudo":
		return s.handleSudo(args)
	case "ping":
		return s.handlePing(args)
	case "curl":
		return s.handleCurl(args)
	case "wget":
		return s.handleWget(args)
	case "nano":
		return s.handleNano(args)
	case "vim":
		return s.handleVim(args)
	case "vi":
		return s.handleVim(args)
	default:
		return fmt.Sprintf("bash: %s: command not found", cmd)
	}
}

func (s *FakeShell) getPrompt() string {
	return fmt.Sprintf("%s@ubuntu-server:%s$ ", s.username, s.currentDir)
}

func (s *FakeShell) SetWindowSize(width, height int) {
	s.windowWidth = width
	s.windowHeight = height
}

func (s *FakeShell) handleLS(args []string) string {
	target := s.currentDir
	for _, arg := range args {
		if strings.HasPrefix(arg, "-") { continue }
		if strings.HasPrefix(arg, "/") { target = path.Clean(arg) } else { target = path.Join(s.currentDir, arg) }
		break
	}

	if !s.fs.IsDir(target) {
		return fmt.Sprintf("ls: cannot access '%s': No such file or directory", target)
	}

	entries, err := s.fs.ReadDir(target)
	if err != nil {
		return fmt.Sprintf("ls: cannot access '%s': %v", target, err)
	}

	var result strings.Builder
	for _, entry := range entries {
		if entry.IsDir() {
			result.WriteString(entry.Name() + "/\n")
		} else {
			result.WriteString(entry.Name() + "\n")
		}
	}

	return strings.TrimSpace(result.String())
}

func (s *FakeShell) handleCD(args []string) string {
	if len(args) == 0 {
		// Go to home directory
		if s.username == "root" {
			s.currentDir = "/root"
		} else {
			s.currentDir = "/home/" + s.username
		}
		return ""
	}

	newDir := args[0]

	// Handle special cases
	if newDir == "~" || newDir == "$HOME" {
		if s.username == "root" {
			s.currentDir = "/root"
		} else {
			s.currentDir = "/home/" + s.username
		}
		return ""
	}

	// Handle relative paths
	if !strings.HasPrefix(newDir, "/") {
		newDir = s.currentDir + "/" + newDir
	}

	// Clean up the path
	newDir = path.Clean(newDir)

	if s.fs.IsDir(newDir) {
		s.currentDir = newDir
		return ""
	}

	return fmt.Sprintf("bash: cd: %s: No such file or directory", args[0])
}

func (s *FakeShell) handleCat(args []string) string {
	if len(args) == 0 {
		return "cat: missing file operand"
	}

	filePath := args[0]
	if !strings.HasPrefix(filePath, "/") {
		filePath = s.currentDir + "/" + filePath
	}

	content, err := s.fs.ReadFile(filePath)
	if err != nil {
		return fmt.Sprintf("cat: %s: No such file or directory", args[0])
	}

	return string(content)
}

func (s *FakeShell) handleID() string {
	return fmt.Sprintf("uid=1000(%s) gid=1000(%s) groups=1000(%s),4(adm),24(cdrom),27(sudo),30(dip),46(plugdev),120(lpadmin),131(lxd),132(sambashare)", s.username, s.username, s.username)
}

func (s *FakeShell) handlePS() string {
	return `    PID TTY          TIME CMD
      1 ?        00:00:01 systemd
      2 ?        00:00:00 kthreadd
      3 ?        00:00:00 rcu_gp
      4 ?        00:00:00 rcu_par_gp
      6 ?        00:00:00 kworker/0:0H-kblockd
      8 ?        00:00:00 mm_percpu_wq
      9 ?        00:00:00 ksoftirqd/0
     10 ?        00:00:00 rcu_sched
     11 ?        00:00:00 migration/0
     12 ?        00:00:00 idle_inject/0
     13 ?        00:00:00 cpuhp/0
     14 ?        00:00:00 cpuhp/1
     15 ?        00:00:00 idle_inject/1
     16 ?        00:00:00 migration/1
     17 ?        00:00:00 ksoftirqd/1
     19 ?        00:00:00 kworker/1:0H-kblockd
     20 ?        00:00:00 cpuhp/2
     21 ?        00:00:00 idle_inject/2
     22 ?        00:00:00 migration/2
     23 ?        00:00:00 ksoftirqd/2
     25 ?        00:00:00 kworker/2:0H-kblockd
     26 ?        00:00:00 cpuhp/3
     27 ?        00:00:00 idle_inject/3
     28 ?        00:00:00 migration/3
     29 ?        00:00:00 ksoftirqd/3
     31 ?        00:00:00 kworker/3:0H-kblockd
   1234 pts/0    00:00:00 bash
   1235 pts/0    00:00:00 ps`
}

func (s *FakeShell) handleUname(args []string) string {
	if len(args) > 0 && args[0] == "-a" {
		return "Linux ubuntu-server 5.4.0-74-generic #83-Ubuntu SMP Sat May 8 02:35:39 UTC 2021 x86_64 x86_64 x86_64 GNU/Linux"
	}
	return "Linux"
}

func (s *FakeShell) handleDF() string {
	return `Filesystem     1K-blocks    Used Available Use% Mounted on
udev            4032000       0   4032000   0% /dev
tmpfs            819200    1024    818176   1% /run
/dev/sda1      52428800 10485760  41943040  20% /
tmpfs           4096000       0   4096000   0% /dev/shm
tmpfs              5120       0      5120   0% /run/lock
tmpfs           4096000       0   4096000   0% /sys/fs/cgroup
/dev/sda15       106858    5356    101502   5% /boot/efi
tmpfs            819200       0    819200   0% /run/user/1000`
}

func (s *FakeShell) handleFree() string {
	return `              total        used        free      shared  buff/cache   available
Mem:        8192000     2048000     6144000       102400      2048000     7168000
Swap:       2097152           0     2097152`
}

func (s *FakeShell) handleUptime() string {
	now := time.Now().UTC()
	elapsed := now.Sub(s.startedAt)
	return fmt.Sprintf("%s up %d min, 1 user, load average: 0.00, 0.00, 0.00", now.Format("15:04:05"), int(elapsed.Minutes()))
}

func (s *FakeShell) handleHistory() string {
	var result strings.Builder
	for i, command := range s.history {
		fmt.Fprintf(&result, "%5d  %s\n", i+1, command)
	}
	return strings.TrimSuffix(result.String(), "\n")
}

func (s *FakeShell) handleDate() string {
	return time.Now().UTC().Format("Mon Jan _2 15:04:05 MST 2006")
}

func (s *FakeShell) handleWho() string {
	return fmt.Sprintf("%s pts/0 %s (%s)", s.username, s.startedAt.Format("2006-01-02 15:04"), s.clientIP)
}

func (s *FakeShell) handleW() string {
	return s.handleUptime() + "\nUSER TTY FROM LOGIN@ WHAT\n" +
		fmt.Sprintf("%s pts/0 %s %s w", s.username, s.clientIP, s.startedAt.Format("15:04"))
}

func (s *FakeShell) handleSudo(args []string) string {
	if len(args) == 0 {
		return "sudo: missing command"
	}

	// Simulate sudo behavior
	command := strings.Join(args, " ")
	return fmt.Sprintf("sudo: %s: command not found", command)
}

func (s *FakeShell) handlePing(args []string) string {
	if len(args) == 0 {
		return "ping: missing host operand"
	}

	host := args[0]
	return fmt.Sprintf(`PING %s (%s) 56(84) bytes of data.
64 bytes from %s: icmp_seq=1 ttl=64 time=0.123 ms
64 bytes from %s: icmp_seq=2 ttl=64 time=0.098 ms
64 bytes from %s: icmp_seq=3 ttl=64 time=0.087 ms

--- %s ping statistics ---
3 packets transmitted, 3 received, 0%% packet loss
rtt min/avg/max/mdev = 0.087/0.102/0.123/0.015 ms`, host, host, host, host, host, host)
}

func (s *FakeShell) handleCurl(args []string) string {
	if len(args) == 0 {
		return "curl: missing URL operand"
	}

	url := args[0]
	return fmt.Sprintf(`<!DOCTYPE html>
<html>
<head>
    <title>Welcome to %s</title>
</head>
<body>
    <h1>Welcome to %s</h1>
    <p>This is a simulated response from %s</p>
</body>
</html>`, url, url, url)
}

func (s *FakeShell) handleWget(args []string) string {
	if len(args) == 0 {
		return "wget: missing URL operand"
	}

	url := args[0]
	return fmt.Sprintf("--2024-01-15 14:30:25--  %s\nResolving %s... 127.0.0.1\nConnecting to %s|127.0.0.1|:80... connected.\nHTTP request sent, awaiting response... 200 OK\nLength: 1024 (1.0K) [text/html]\nSaving to: 'index.html'\n\n100%%[==================>] 1,024       --.-K/s   in 0.001s\n\n2024-01-15 14:30:25 (1.0 MB/s) - 'index.html' saved [1024/1024]", url, url, url)
}

func (s *FakeShell) handleNano(args []string) string {
	return "nano: command not found"
}

func (s *FakeShell) handleVim(args []string) string {
	return "vim: command not found"
}

// isExecutionAttempt detects if a command is trying to execute files
func (s *FakeShell) isExecutionAttempt(cmd string, args []string) bool {
	// Check for direct execution attempts
	executionCommands := []string{
		"./", "./", "bash", "sh", "python", "python3", "perl", "ruby", "php", "node", "java",
		"exec", "eval", "source", ".", "chmod", "chown", "su", "sudo", "run", "start",
		"cmd", "powershell", "wscript", "cscript", "mshta", "rundll32", "regsvr32",
	}

	cmdLower := strings.ToLower(cmd)
	for _, execCmd := range executionCommands {
		if strings.Contains(cmdLower, execCmd) {
			return true
		}
	}

	// Check for file execution patterns
	if len(args) > 0 {
		firstArg := args[0]

		// Check for executable file extensions
		execExtensions := []string{".sh", ".py", ".pl", ".rb", ".php", ".js", ".exe", ".bat", ".cmd", ".com", ".scr", ".vbs"}
		for _, ext := range execExtensions {
			if strings.HasSuffix(strings.ToLower(firstArg), ext) {
				return true
			}
		}

		// Check for shebang execution
		if strings.HasPrefix(firstArg, "#!/") {
			return true
		}

		// Check for relative path execution
		if strings.HasPrefix(firstArg, "./") || strings.HasPrefix(firstArg, "../") {
			return true
		}
	}

	// Check for command substitution and execution
	fullCommand := cmd + " " + strings.Join(args, " ")
	executionPatterns := []string{
		"$((", "`", "exec ", "eval ", "system(", "shell_exec(", "passthru(",
		"wget ", "curl ", "nc ", "netcat", "telnet", "ssh ", "scp ",
		"rm -rf", "del /f", "format ", "fdisk", "mkfs", "dd if=",
	}

	fullCommandLower := strings.ToLower(fullCommand)
	for _, pattern := range executionPatterns {
		if strings.Contains(fullCommandLower, pattern) {
			return true
		}
	}

	return false
}
