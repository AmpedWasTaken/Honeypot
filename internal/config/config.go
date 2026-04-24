package config

import (
	"fmt"
	"os"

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
	viper.SetConfigFile(configPath)
	viper.SetConfigType("yaml")

	// Set defaults
	setDefaults()

	// Read config file
	if err := viper.ReadInConfig(); err != nil {
		if _, ok := err.(viper.ConfigFileNotFoundError); ok {
			return nil, fmt.Errorf("config file not found: %s", configPath)
		}
		return nil, fmt.Errorf("error reading config file: %v", err)
	}

	var config Config
	if err := viper.Unmarshal(&config); err != nil {
		return nil, fmt.Errorf("error unmarshaling config: %v", err)
	}

	// Validate configuration
	if err := validateConfig(&config); err != nil {
		return nil, fmt.Errorf("invalid configuration: %v", err)
	}

	return &config, nil
}

func setDefaults() {
	viper.SetDefault("server.ssh.port", 2222)
	viper.SetDefault("server.ssh.host", "0.0.0.0")
	viper.SetDefault("server.ssh.banner", "Ubuntu 20.04.6 LTS")
	viper.SetDefault("server.ssh.max_auth_tries", 3)
	viper.SetDefault("server.ssh.password_auth", true)
	viper.SetDefault("server.ssh.public_key_auth", true)

	viper.SetDefault("server.ftp.port", 2121)
	viper.SetDefault("server.ftp.host", "0.0.0.0")
	viper.SetDefault("server.ftp.passive_ports.start", 30000)
	viper.SetDefault("server.ftp.passive_ports.end", 30100)
	viper.SetDefault("server.ftp.max_connections", 100)

	viper.SetDefault("logging.level", "info")
	viper.SetDefault("logging.file", "honeypot.log")
	viper.SetDefault("logging.json_format", true)
	viper.SetDefault("logging.log_commands", true)
	viper.SetDefault("logging.log_file_operations", true)
	viper.SetDefault("logging.log_network_activity", true)

	viper.SetDefault("sandbox.enabled", true)
	viper.SetDefault("sandbox.max_sessions", 50)
	viper.SetDefault("sandbox.session_timeout", "30m")
	viper.SetDefault("sandbox.memory_limit", "100MB")
	viper.SetDefault("sandbox.disk_quota", "1GB")

	viper.SetDefault("filesystem.root_path", "./fake_fs")
	viper.SetDefault("filesystem.create_common_dirs", true)
	viper.SetDefault("filesystem.fake_users", true)
	viper.SetDefault("filesystem.fake_processes", true)

	// Default authentication credentials
	viper.SetDefault("auth.users", []map[string]string{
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

	if config.Server.FTP.PassivePorts.Start >= config.Server.FTP.PassivePorts.End {
		return fmt.Errorf("invalid passive port range: start=%d, end=%d",
			config.Server.FTP.PassivePorts.Start, config.Server.FTP.PassivePorts.End)
	}

	// Create filesystem root if it doesn't exist
	if err := os.MkdirAll(config.Filesystem.RootPath, 0755); err != nil {
		return fmt.Errorf("failed to create filesystem root: %v", err)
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
