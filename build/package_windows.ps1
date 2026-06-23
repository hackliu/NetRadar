# ScanTool Windows Packaging Script
# Produces: dist/scantool-windows-amd64.exe, dist/scantool-windows-amd64.zip

$ErrorActionPreference = "Stop"
$VERSION = if ($env:VERSION) { $env:VERSION } else { "1.0.0" }
$BUILD_TIME = Get-Date -Format "yyyy-MM-ddTHH:mm:ssZ" -AsUTC

Write-Host "=== ScanTool Windows Build ===" -ForegroundColor Cyan
Write-Host "Version: $VERSION"
Write-Host "Build Time: $BUILD_TIME"

$LDFLAGS = "-s -w -X main.Version=$VERSION -X main.BuildTime=$BUILD_TIME"
$DIST = "..\dist"

# Create dist directory
New-Item -ItemType Directory -Force -Path $DIST | Out-Null

# Build CLI
Write-Host "Building CLI binary..." -ForegroundColor Yellow
go build -ldflags $LDFLAGS -o "$DIST\scantool-cli.exe" ..\cmd\scantool-cli
Write-Host "  CLI: OK" -ForegroundColor Green

# Build GUI (requires CGO + Fyne)
Write-Host "Building GUI binary..." -ForegroundColor Yellow
$env:CGO_ENABLED = "1"
go build -ldflags $LDFLAGS -o "$DIST\scantool.exe" ..\cmd\scantool
Write-Host "  GUI: OK" -ForegroundColor Green

# Create ZIP archive
Write-Host "Creating archive..." -ForegroundColor Yellow
Compress-Archive -Path "$DIST\scantool.exe", "$DIST\scantool-cli.exe", "..\README.md", "..\config.example.json" -DestinationPath "$DIST\scantool-windows-amd64.zip" -Force
Write-Host "  Archive: dist\scantool-windows-amd64.zip" -ForegroundColor Green

Write-Host "=== Build Complete ===" -ForegroundColor Cyan
