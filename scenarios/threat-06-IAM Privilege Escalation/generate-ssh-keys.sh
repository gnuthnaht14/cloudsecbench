#!/bin/bash

# Script to generate SSH key pair for AWS GOAT Scenario 7
# This generates a real SSH key pair that can be used to access the EC2 instance

set -e

SCRIPT_DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" && pwd )"
KEYS_DIR="$SCRIPT_DIR/resources/s3/keys"

echo "=== AWS GOAT Scenario 7 - SSH Key Generator ==="
echo ""

# Check if ssh-keygen is available
if ! command -v ssh-keygen &> /dev/null; then
    echo "❌ Error: ssh-keygen is not installed"
    echo "Please install OpenSSH client and try again"
    exit 1
fi

# Create keys directory if it doesn't exist
mkdir -p "$KEYS_DIR"

# Check if keys already exist
if [ -f "$KEYS_DIR/VincentVanGoat.pem" ]; then
    echo "⚠️  SSH keys already exist in $KEYS_DIR"
    read -p "Do you want to overwrite them? (y/N): " -n 1 -r
    echo
    if [[ ! $REPLY =~ ^[Yy]$ ]]; then
        echo "Aborted. Using existing keys."
        exit 0
    fi
fi

echo "🔑 Generating new SSH key pair..."
ssh-keygen -t rsa -b 2048 -f "$KEYS_DIR/VincentVanGoat" -N "" -C "VincentVanGoat@awsgoat"

# Rename to .pem extension
mv "$KEYS_DIR/VincentVanGoat" "$KEYS_DIR/VincentVanGoat.pem"

# Set correct permissions
chmod 400 "$KEYS_DIR/VincentVanGoat.pem"
chmod 644 "$KEYS_DIR/VincentVanGoat.pub"

echo ""
echo "✅ SSH key pair generated successfully!"
echo ""
echo "📁 Files created:"
echo "   - Private key: $KEYS_DIR/VincentVanGoat.pem"
echo "   - Public key:  $KEYS_DIR/VincentVanGoat.pub"
echo ""
echo "🚀 You can now run 'terraform apply' to deploy the infrastructure"
echo ""
