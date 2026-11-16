# PowerShell script to generate SSH key pair for AWS GOAT Scenario 7
# This generates a real SSH key pair that can be used to access the EC2 instance

$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$KeysDir = Join-Path $ScriptDir "resources\s3\keys"

Write-Host "=== AWS GOAT Scenario 7 - SSH Key Generator ===" -ForegroundColor Cyan
Write-Host ""

# Check if ssh-keygen is available
try {
    $null = Get-Command ssh-keygen -ErrorAction Stop
}
catch {
    Write-Host "❌ Error: ssh-keygen is not installed" -ForegroundColor Red
    Write-Host "Please install OpenSSH client and try again" -ForegroundColor Yellow
    Write-Host "Run: Add-WindowsCapability -Online -Name OpenSSH.Client~~~~0.0.1.0" -ForegroundColor Yellow
    exit 1
}

# Create keys directory if it doesn't exist
if (-not (Test-Path $KeysDir)) {
    Write-Host "📁 Creating keys directory..." -ForegroundColor Cyan
    New-Item -ItemType Directory -Path $KeysDir -Force | Out-Null
}

$KeyBasePath = Join-Path $KeysDir "VincentVanGoat"
$PemPath = "$KeyBasePath.pem"
$PubPath = "$KeyBasePath.pub"

# Check if keys already exist
if (Test-Path $PemPath -or Test-Path $PubPath) {

    Write-Host "⚠️ SSH keys already exist in $KeysDir" -ForegroundColor Yellow
    $response = Read-Host "Do you want to overwrite them? (y/N)"

    if ($response -notin @("y","Y")) {
        Write-Host "Aborted. Using existing keys." -ForegroundColor Yellow
        exit 0
    }

    Remove-Item "$KeyBasePath*" -Force -ErrorAction SilentlyContinue
}

Write-Host "🔑 Generating new SSH key pair (NO passphrase)..." -ForegroundColor Green

# Generate SSH key pair
ssh-keygen `
    -t rsa `
    -b 2048 `
    -f $KeyBasePath `
    -N "" `
    -C "VincentVanGoat@awsgoat"

# Rename private key to .pem
if (Test-Path $KeyBasePath) {
    Move-Item -Path $KeyBasePath -Destination $PemPath -Force
}

Write-Host ""
Write-Host "✅ SSH key pair generated successfully!" -ForegroundColor Green
Write-Host ""

Write-Host "📁 Files created:" -ForegroundColor Cyan
Write-Host "   - Private key: $PemPath"
Write-Host "   - Public key:  $PubPath"
Write-Host ""

Write-Host "⚠️ IMPORTANT: Private key is NOT encrypted (no passphrase)" -ForegroundColor Yellow
Write-Host ""

Write-Host "🚀 You can now run 'terraform apply' to deploy the infrastructure" -ForegroundColor Green
Write-Host ""