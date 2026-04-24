package logger

// LoggerWrapper wraps EnhancedLogger to implement the Logger interface
type LoggerWrapper struct {
	*EnhancedLogger
}

// Ensure LoggerWrapper implements LoggerInterface
var _ LoggerInterface = (*LoggerWrapper)(nil)
