#!/bin/bash

# Honeypot Startup Script

echo "Starting Honeypot SSH/FTP Server..."

# Check if Go is installed
if ! command -v go &> /dev/null; then
    echo "Error: Go is not installed. Please install Go first."
    exit 1
fi

# Create fake filesystem directory if it doesn't exist
mkdir -p ./fake_fs

# Download dependencies
echo "Downloading dependencies..."
go mod tidy

# Build the application
echo "Building honeypot..."
go build -o honeypot main.go

if [ $? -eq 0 ]; then
    echo "Build successful!"
    echo ""
    echo "Starting honeypot servers..."
    echo "SSH server will be available on port 2222"
    echo "FTP server will be available on port 2121"
    echo ""
    echo "To connect:"
    echo "  SSH: ssh user@localhost -p 2222"
    echo "  FTP: ftp localhost 2121"
    echo ""
    echo "Press Ctrl+C to stop the servers"
    echo ""
    
    # Run the honeypot
    ./honeypot
else
    echo "Build failed!"
    exit 1
fi
