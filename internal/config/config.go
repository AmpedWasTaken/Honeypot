package config

import (
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/spf13/viper"
)

type Config struct {
	Server     ServerConfig     `mapstructure:"server"`
	Logging    LoggingConfig    `mapstructure:"logging"`
	Sandbox    SandboxConfig    `mapstructure:"sandbox"`
	Filesystem FilesystemConfig `mapstructure:"filesystem"`
	Auth       AuthConfig       `mapstructure:"auth"`
}

type ServerConfig struct {
	SSH SSHConfig `mapstructure:"ssh"`
	FTP FTPConfig `mapstructure:"ftp"`
}

type SSHConfig struct {
	Port          int    `mapstructure:"port"`
	Host          string `mapstructure:"host"`
	Banner        string `mapstructure:"banner"`
	HostKeyFile   string `mapstructure:"host_key_file"`
	MaxAuthTries  int    `mapstructure:"max_auth_tries"`
	PasswordAuth  bool   `mapstructure:"password_auth"`
	PublicKeyAuth bool   `mapstructure:"public_key_auth"`
}

type FTPConfig struct {
	Port           int          `mapstructure:"port"`
	Host           string       `mapstructure:"host"`
	PassivePorts   PassivePorts `mapstructure:"passive_ports"`
	MaxConnections int          `mapstructure:"max_connections"`
}

type PassivePorts struct {
	Start int `mapstructure:"start"`
	End   int `mapstructure:"end"`
}

type LoggingConfig struct {
	Level              string `mapstructure:"level"`
	File               string `mapstructure:"file"`
	JSONFormat         bool   `mapstructure:"json_format"`
	LogCommands        bool   `mapstructure:"log_commands"`
	LogFileOps         bool   `mapstructure:"log_file_operations"`
	LogNetworkActivity bool   `mapstructure:"log_network_activity"`
	AuthLog            string `mapstructure:"auth_log"`
	CommandLog         string `mapstructure:"command_log"`
	FileLog            string `mapstructure:"file_log"`
	SessionLog         string `mapstructure:"session_log"`
	SecurityLog        string `mapstructure:"security_log"`
}

type SandboxConfig struct {
	Enabled        bool   `mapstructure:"enabled"`
	MaxSessions    int    `mapstructure:"max_sessions"`
	SessionTimeout string `mapstructure:"session_timeout"`
	MemoryLimit    string `mapstructure:"memory_limit"`
	DiskQuota      string `mapstructure:"disk_quota"`
}

type FilesystemConfig struct {
	RootPath         string `mapstructure:"root_path"`
	CreateCommonDirs bool   `mapstructure:"create_common_dirs"`
	FakeUsers        bool   `mapstructure:"fake_users"`
	FakeProcesses    bool   `mapstructure:"fake_processes"`
}

type AuthConfig struct {
	Users []UserCredential `mapstructure:"users"`
}

type UserCredential struct {
	Username string `mapstructure:"username"`
	Password string `mapstructure:"password"`
}

func Load(configPath string) (*Config, error) {
	v := viper.New()
	v.SetConfigFile(configPath)
	v.SetConfigType("yaml")

	// Set defaults
	setDefaults(v)

	// Read config file
	if err := v.ReadInConfig(); err != nil {
		if _, ok := err.(viper.ConfigFileNotFoundError); ok {
			return nil, fmt.Errorf("config file not found: %s", configPath)
		}
		return nil, fmt.Errorf("error reading config file: %v", err)
	}

	var config Config
	if err := v.UnmarshalExact(&config); err != nil {
		return nil, fmt.Errorf("error unmarshaling config: %v", err)
	}

	// Validate configuration
	if err := validateConfig(&config); err != nil {
		return nil, fmt.Errorf("invalid configuration: %v", err)
	}

	return &config, nil
}

func setDefaults(v *viper.Viper) {
	v.SetDefault("server.ssh.host_key_file", "data/ssh_host_ed25519_key")
	v.SetDefault("server.ssh.port", 2222)
	v.SetDefault("server.ssh.host", "127.0.0.1")
	v.SetDefault("server.ssh.banner", "Ubuntu 20.04.6 LTS")
	v.SetDefault("server.ssh.max_auth_tries", 3)
	v.SetDefault("server.ssh.password_auth", true)
	v.SetDefault("server.ssh.public_key_auth", false)

	v.SetDefault("server.ftp.port", 2121)
	v.SetDefault("server.ftp.host", "127.0.0.1")
	v.SetDefault("server.ftp.passive_ports.start", 30000)
	v.SetDefault("server.ftp.passive_ports.end", 30100)
	v.SetDefault("server.ftp.max_connections", 100)

	v.SetDefault("logging.auth_log", "logs/auth.log")
	v.SetDefault("logging.command_log", "logs/commands.log")
	v.SetDefault("logging.file_log", "logs/files.log")
	v.SetDefault("logging.session_log", "logs/sessions.log")
	v.SetDefault("logging.security_log", "logs/security.log")
	v.SetDefault("logging.level", "info")
	v.SetDefault("logging.file", "honeypot.log")
	v.SetDefault("logging.json_format", true)
	v.SetDefault("logging.log_commands", true)
	v.SetDefault("logging.log_file_operations", true)
	v.SetDefault("logging.log_network_activity", true)

	v.SetDefault("sandbox.enabled", true)
	v.SetDefault("sandbox.max_sessions", 50)
	v.SetDefault("sandbox.session_timeout", "30m")
	v.SetDefault("sandbox.memory_limit", "100MB")
	v.SetDefault("sandbox.disk_quota", "1GB")

	v.SetDefault("filesystem.root_path", "./fake_fs")
	v.SetDefault("filesystem.create_common_dirs", true)
	v.SetDefault("filesystem.fake_users", true)
	v.SetDefault("filesystem.fake_processes", true)

	// Default authentication credentials
	v.SetDefault("auth.users", []map[string]string{
		{"username": "admin", "password": "admin"},
		{"username": "root", "password": "root"},
		{"username": "user", "password": "user"},
		{"username": "guest", "password": "guest"},
	})
}

func validateConfig(config *Config) error {
	// Validate SSH config
	if config.Server.SSH.Port <= 0 || config.Server.SSH.Port > 65535 {
		return fmt.Errorf("invalid SSH port: %d", config.Server.SSH.Port)
	}

	// Validate FTP config
	if config.Server.FTP.Port <= 0 || config.Server.FTP.Port > 65535 {
		return fmt.Errorf("invalid FTP port: %d", config.Server.FTP.Port)
	}

	if config.Server.FTP.PassivePorts.Start < 1024 || config.Server.FTP.PassivePorts.End > 65535 || config.Server.FTP.PassivePorts.Start >= config.Server.FTP.PassivePorts.End {
		return fmt.Errorf("invalid passive port range: start=%d, end=%d",
			config.Server.FTP.PassivePorts.Start, config.Server.FTP.PassivePorts.End)
	}

	if config.Server.SSH.Port == config.Server.FTP.Port {
		return fmt.Errorf("SSH and FTP must use distinct ports")
	}
	for _, port := range []int{config.Server.SSH.Port, config.Server.FTP.Port} {
		if port >= config.Server.FTP.PassivePorts.Start && port <= config.Server.FTP.PassivePorts.End {
			return fmt.Errorf("control port overlaps FTP passive range")
		}
	}
	for _, host := range []string{config.Server.SSH.Host, config.Server.FTP.Host} {
		if net.ParseIP(host) == nil {
			return fmt.Errorf("listener host must be an IP address")
		}
	}
	if strings.TrimSpace(config.Server.SSH.HostKeyFile) == "" {
		return fmt.Errorf("SSH host_key_file must not be empty")
	}
	if config.Server.SSH.MaxAuthTries < 1 || config.Server.SSH.MaxAuthTries > 20 {
		return fmt.Errorf("max_auth_tries must be between 1 and 20")
	}
	if !config.Server.SSH.PasswordAuth && !config.Server.SSH.PublicKeyAuth {
		return fmt.Errorf("enable at least one SSH authentication method")
	}
	if !config.Sandbox.Enabled || config.Sandbox.MaxSessions < 1 || config.Sandbox.MaxSessions > 1000 {
		return fmt.Errorf("session tracking must be enabled with 1 to 1000 sessions")
	}
	if config.Server.FTP.MaxConnections < 1 || config.Server.FTP.MaxConnections > 1000 {
		return fmt.Errorf("FTP max_connections must be between 1 and 1000")
	}
	timeout, err := time.ParseDuration(config.Sandbox.SessionTimeout)
	if err != nil || timeout < time.Second || timeout > 24*time.Hour {
		return fmt.Errorf("session_timeout must be between 1s and 24h")
	}
	for _, user := range config.Auth.Users {
		if strings.TrimSpace(user.Username) == "" || user.Password == "" {
			return fmt.Errorf("decoy usernames and passwords must not be empty")
		}
	}
	if len(config.Auth.Users) == 0 {
		return fmt.Errorf("at least one decoy account is required")
	}

	return nil
}

// ValidateCredentials checks if the provided username and password are valid
func (c *Config) ValidateCredentials(username, password string) bool {
	for _, user := range c.Auth.Users {
		if user.Username == username && user.Password == password {
			return true
		}
	}
	return false
}

// GetValidUsers returns a list of valid usernames for public key authentication
func (c *Config) GetValidUsers() []string {
	users := make([]string, len(c.Auth.Users))
	for i, user := range c.Auth.Users {
		users[i] = user.Username
	}
	return users
}
