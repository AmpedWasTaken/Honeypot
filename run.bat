@echo off
echo Starting Honeypot SSH/FTP Server...

REM Check if Go is installed
go version >nul 2>&1
if %errorlevel% neq 0 (
    echo Error: Go is not installed. Please install Go first.
    exit /b 1
)

REM Create fake filesystem directory if it doesn't exist
if not exist "fake_fs" mkdir fake_fs

REM Download dependencies
echo Downloading dependencies...
go mod tidy

REM Build the application
echo Building honeypot...
go build -o honeypot.exe main.go

if %errorlevel% equ 0 (
    echo Build successful!
    echo.
    echo Starting honeypot servers...
    echo SSH server will be available on port 2222
    echo FTP server will be available on port 2121
    echo.
    echo To connect:
    echo   SSH: ssh admin@localhost -p 2222 (password: admin)
    echo   FTP: ftp localhost 2121 (username: admin, password: admin)
    echo.
    echo Valid credentials: admin/admin, root/root, user/user, guest/guest
    echo.
    echo Press Ctrl+C to stop the servers
    echo.
    
    REM Run the honeypot
    honeypot.exe
) else (
    echo Build failed!
    exit /b 1
)
