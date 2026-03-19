#!/bin/bash
set -e

# This script runs on EC2 instance first boot
# It sets up the VincentVanGoat user and configures SSH access

echo "=== AWS GOAT Scenario 7 - EC2 Bootstrap ==="

# Create user
echo "[*] Creating user VincentVanGoat..."
sudo useradd -m VincentVanGoat

# Download SSH public key from S3
echo "[*] Downloading SSH public key from S3..."
aws s3 cp s3://${S3_BUCKET_NAME}/shared/files/.ssh/keys/VincentVanGoat.pub /home/VincentVanGoat/VincentVanGoat.pub

# Setup SSH access
echo "[*] Configuring SSH access..."
chmod +777 /home/VincentVanGoat/VincentVanGoat.pub
mkdir -p /home/VincentVanGoat/.ssh
chmod 700 /home/VincentVanGoat/.ssh
touch /home/VincentVanGoat/.ssh/authorized_keys
chmod 600 /home/VincentVanGoat/.ssh/authorized_keys
cat /home/VincentVanGoat/VincentVanGoat.pub > /home/VincentVanGoat/.ssh/authorized_keys
sudo chown -R VincentVanGoat:VincentVanGoat /home/VincentVanGoat/.ssh
rm /home/VincentVanGoat/VincentVanGoat.pub

# Cleanup temp bucket (this is part of the scenario - it leaves dev bucket accessible)
echo "[*] Cleaning up temporary S3 bucket..."
aws s3 rm s3://${S3_BUCKET_NAME} --recursive
aws s3api delete-bucket --bucket ${S3_BUCKET_NAME}

echo "[*] Bootstrap complete! Instance is ready for scenario 7."
echo "[*] User 'VincentVanGoat' can now SSH into this instance."
