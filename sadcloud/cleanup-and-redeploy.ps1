#!/usr/bin/env pwsh
# Sadcloud Complete Cleanup Script
# Usage: .\cleanup-and-redeploy.ps1

$ErrorActionPreference = "Continue"

Write-Host "`n========================================" -ForegroundColor Cyan
Write-Host "  SADCLOUD COMPLETE CLEANUP SCRIPT" -ForegroundColor Cyan
Write-Host "========================================`n" -ForegroundColor Cyan

# Step 1: Terraform Destroy
Write-Host "[1/8] Running Terraform Destroy..." -ForegroundColor Yellow
terraform destroy -var-file="terraform-new-ver.tfvars" -auto-approve
if ($LASTEXITCODE -ne 0) {
    Write-Host "⚠ Destroy had errors, continuing with cleanup..." -ForegroundColor Red
}

Write-Host "`n⏳ Waiting 30s for AWS eventual consistency..." -ForegroundColor Cyan
Start-Sleep -Seconds 30

# Step 2: Cleanup Orphaned IAM Resources
Write-Host "`n[2/8] Cleaning IAM resources..." -ForegroundColor Yellow

# Delete IAM Groups
$groups = @("sadcloudInlineGroup", "sadcloud_superuser")
foreach ($g in $groups) {
    $exists = aws iam get-group --group-name $g 2>$null
    if ($exists) {
        Write-Host "  Deleting group: $g" -ForegroundColor Gray
        
        # Delete inline policies
        $policies = aws iam list-group-policies --group-name $g --query 'PolicyNames' --output text 2>$null
        if ($policies) {
            foreach ($p in $policies.Split()) { 
                aws iam delete-group-policy --group-name $g --policy-name $p 2>$null
            }
        }
        
        # Detach managed policies
        $attachedPolicies = aws iam list-attached-group-policies --group-name $g --query 'AttachedPolicies[].PolicyArn' --output text 2>$null
        if ($attachedPolicies) {
            foreach ($arn in $attachedPolicies.Split()) { 
                aws iam detach-group-policy --group-name $g --policy-arn $arn 2>$null
            }
        }
        
        aws iam delete-group --group-name $g 2>$null
    }
}

# Delete IAM User
$user = "sadcloudInlineUser"
$userExists = aws iam get-user --user-name $user 2>$null
if ($userExists) {
    Write-Host "  Deleting user: $user" -ForegroundColor Gray
    
    # Delete inline policies
    $userPolicies = aws iam list-user-policies --user-name $user --query 'PolicyNames' --output text 2>$null
    if ($userPolicies) {
        foreach ($p in $userPolicies.Split()) {
            aws iam delete-user-policy --user-name $user --policy-name $p 2>$null
        }
    }
    
    aws iam delete-user --user-name $user 2>$null
}

# Delete custom IAM policies
$customPolicies = aws iam list-policies --scope Local --query 'Policies[?contains(PolicyName, `sadcloud`) || contains(PolicyName, `wildcard`)].PolicyArn' --output text 2>$null
if ($customPolicies) {
    foreach ($arn in $customPolicies.Split()) {
        Write-Host "  Deleting policy: $arn" -ForegroundColor Gray
        aws iam delete-policy --policy-arn $arn 2>$null
    }
}

# Delete IAM Roles (terraform-*, eks-*, awsconfig-*)
$roles = aws iam list-roles --query 'Roles[?starts_with(RoleName, `terraform-`) || starts_with(RoleName, `eks-cluster-sadcloud`) || starts_with(RoleName, `awsconfig-`) || starts_with(RoleName, `sadcloud`)].RoleName' --output text 2>$null
if ($roles) {
    foreach ($role in $roles.Split()) {
        Write-Host "  Deleting role: $role" -ForegroundColor Gray
        
        # Detach managed policies
        $attachedPolicies = aws iam list-attached-role-policies --role-name $role --query 'AttachedPolicies[].PolicyArn' --output text 2>$null
        if ($attachedPolicies) {
            foreach ($arn in $attachedPolicies.Split()) { 
                aws iam detach-role-policy --role-name $role --policy-arn $arn 2>$null
            }
        }
        
        # Delete inline policies
        $inlinePolicies = aws iam list-role-policies --role-name $role --query 'PolicyNames' --output text 2>$null
        if ($inlinePolicies) {
            foreach ($p in $inlinePolicies.Split()) {
                aws iam delete-role-policy --role-name $role --policy-name $p 2>$null
            }
        }
        
        aws iam delete-role --role-name $role 2>$null
    }
}

# Step 3: Cleanup VPCs
Write-Host "`n[3/8] Cleaning VPC resources..." -ForegroundColor Yellow
$vpcs = aws ec2 describe-vpcs --filters "Name=isDefault,Values=false" --query 'Vpcs[].VpcId' --output text 2>$null

if ($vpcs -and ![string]::IsNullOrWhiteSpace($vpcs)) {
    foreach ($vpc in $vpcs.Split()) {
        Write-Host "  Cleaning VPC: $vpc" -ForegroundColor Gray
        
        # Delete Internet Gateways
        $igws = aws ec2 describe-internet-gateways --filters "Name=attachment.vpc-id,Values=$vpc" --query 'InternetGateways[].InternetGatewayId' --output text 2>$null
        if ($igws) {
            foreach ($igw in $igws.Split()) {
                aws ec2 detach-internet-gateway --internet-gateway-id $igw --vpc-id $vpc 2>$null
                aws ec2 delete-internet-gateway --internet-gateway-id $igw 2>$null
            }
        }
        
        # Delete Subnets
        $subnets = aws ec2 describe-subnets --filters "Name=vpc-id,Values=$vpc" --query 'Subnets[].SubnetId' --output text 2>$null
        if ($subnets) {
            foreach ($subnet in $subnets.Split()) {
                aws ec2 delete-subnet --subnet-id $subnet 2>$null
            }
        }
        
        # Delete Route Tables
        $rtbs = aws ec2 describe-route-tables --filters "Name=vpc-id,Values=$vpc" --query 'RouteTables[?Associations[0].Main!=`true`].RouteTableId' --output text 2>$null
        if ($rtbs) {
            foreach ($rtb in $rtbs.Split()) {
                aws ec2 delete-route-table --route-table-id $rtb 2>$null
            }
        }
        
        # Delete Security Groups
        $sgs = aws ec2 describe-security-groups --filters "Name=vpc-id,Values=$vpc" --query 'SecurityGroups[?GroupName!=`default`].GroupId' --output text 2>$null
        if ($sgs) {
            foreach ($sg in $sgs.Split()) {
                aws ec2 delete-security-group --group-id $sg 2>$null
            }
        }
        
        Start-Sleep -Seconds 2
        aws ec2 delete-vpc --vpc-id $vpc 2>$null
    }
} else {
    Write-Host "  No custom VPCs found" -ForegroundColor Green
}

# Step 4: Cleanup S3 Buckets
Write-Host "`n[4/8] Cleaning S3 buckets..." -ForegroundColor Yellow
$buckets = aws s3 ls | Select-String "sadcloud" | ForEach-Object { $_.ToString().Trim().Split()[2] }
if ($buckets) {
    foreach ($bucket in $buckets) {
        Write-Host "  Deleting bucket: $bucket" -ForegroundColor Gray
        aws s3 rb "s3://$bucket" --force 2>$null
    }
} else {
    Write-Host "  No sadcloud buckets found" -ForegroundColor Green
}

# Step 5: Cleanup KMS Aliases
Write-Host "`n[5/8] Cleaning KMS aliases..." -ForegroundColor Yellow
$aliases = @("alias/exposed", "alias/unrotated")
foreach ($alias in $aliases) {
    $exists = aws kms describe-key --key-id $alias 2>$null
    if ($exists) {
        Write-Host "  Deleting KMS alias: $alias" -ForegroundColor Gray
        aws kms delete-alias --alias-name $alias 2>$null
    }
}

# Step 6: Cleanup CloudWatch Log Groups
Write-Host "`n[6/8] Cleaning CloudWatch log groups..." -ForegroundColor Yellow
$logGroups = aws logs describe-log-groups --query 'logGroups[?contains(logGroupName, `sadcloud`)].logGroupName' --output text 2>$null
if ($logGroups) {
    foreach ($lg in $logGroups.Split()) {
        Write-Host "  Deleting log group: $lg" -ForegroundColor Gray
        aws logs delete-log-group --log-group-name $lg 2>$null
    }
}

# Step 7: Cleanup CloudFormation Stacks
Write-Host "`n[7/8] Cleaning CloudFormation stacks..." -ForegroundColor Yellow
$stacks = aws cloudformation list-stacks --stack-status-filter CREATE_COMPLETE UPDATE_COMPLETE --query 'StackSummaries[?contains(StackName, `sadcloud`)].StackName' --output text 2>$null
if ($stacks) {
    foreach ($stack in $stacks.Split()) {
        Write-Host "  Deleting stack: $stack" -ForegroundColor Gray
        aws cloudformation delete-stack --stack-name $stack 2>$null
    }
    Write-Host "  Waiting for stack deletion..." -ForegroundColor Gray
    Start-Sleep -Seconds 10
}

# Step 8: Clean Local State
Write-Host "`n[8/8] Cleaning local Terraform state..." -ForegroundColor Yellow
Remove-Item -Path ".terraform" -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item -Path ".terraform.lock.hcl" -Force -ErrorAction SilentlyContinue
Remove-Item -Path "terraform.tfstate*" -Force -ErrorAction SilentlyContinue
Write-Host "  Local state cleaned" -ForegroundColor Green

# Final Verification
Write-Host "`n========================================" -ForegroundColor Cyan
Write-Host "  VERIFICATION" -ForegroundColor Cyan
Write-Host "========================================`n" -ForegroundColor Cyan

Write-Host "EC2 Instances:" -ForegroundColor Yellow
$instances = aws ec2 describe-instances --query 'Reservations[*].Instances[?State.Name!=`terminated`].InstanceId' --output text
if ([string]::IsNullOrWhiteSpace($instances)) {
    Write-Host "  ✓ No running instances" -ForegroundColor Green
} else {
    Write-Host "  ⚠ Found: $instances" -ForegroundColor Red
}

Write-Host "`nVPCs (non-default):" -ForegroundColor Yellow
$remainingVpcs = aws ec2 describe-vpcs --filters "Name=isDefault,Values=false" --query 'Vpcs[].VpcId' --output text
if ([string]::IsNullOrWhiteSpace($remainingVpcs)) {
    Write-Host "  ✓ No custom VPCs" -ForegroundColor Green
} else {
    Write-Host "  ⚠ Found: $remainingVpcs" -ForegroundColor Red
}

Write-Host "`nS3 Buckets:" -ForegroundColor Yellow
$remainingBuckets = aws s3 ls | Select-String "sadcloud"
if (!$remainingBuckets) {
    Write-Host "  ✓ No sadcloud buckets" -ForegroundColor Green
} else {
    Write-Host "  ⚠ Found sadcloud buckets" -ForegroundColor Red
}

Write-Host "`nIAM Resources:" -ForegroundColor Yellow
$iamGroups = aws iam list-groups --query 'Groups[?contains(GroupName, `sadcloud`)].GroupName' --output text
$iamUsers = aws iam list-users --query 'Users[?contains(UserName, `sadcloud`)].UserName' --output text
$iamRoles = aws iam list-roles --query 'Roles[?starts_with(RoleName, `terraform-`) || starts_with(RoleName, `eks-cluster-sadcloud`) || starts_with(RoleName, `awsconfig-`) || starts_with(RoleName, `sadcloud`)].RoleName' --output text
$iamPolicies = aws iam list-policies --scope Local --query 'Policies[?contains(PolicyName, `sadcloud`) || contains(PolicyName, `wildcard`)].PolicyName' --output text
if ([string]::IsNullOrWhiteSpace($iamGroups) -and [string]::IsNullOrWhiteSpace($iamUsers) -and [string]::IsNullOrWhiteSpace($iamRoles) -and [string]::IsNullOrWhiteSpace($iamPolicies)) {
    Write-Host "  ✓ No sadcloud IAM resources" -ForegroundColor Green
} else {
    if ($iamGroups) { Write-Host "  ⚠ Groups: $iamGroups" -ForegroundColor Red }
    if ($iamUsers) { Write-Host "  ⚠ Users: $iamUsers" -ForegroundColor Red }
    if ($iamRoles) { Write-Host "  ⚠ Roles: $iamRoles" -ForegroundColor Red }
    if ($iamPolicies) { Write-Host "  ⚠ Policies: $iamPolicies" -ForegroundColor Red }
}

Write-Host "`nKMS Aliases:" -ForegroundColor Yellow
$kmsAliases = aws kms list-aliases --query 'Aliases[?contains(AliasName, `exposed`) || contains(AliasName, `unrotated`)].AliasName' --output text
if ([string]::IsNullOrWhiteSpace($kmsAliases)) {
    Write-Host "  ✓ No sadcloud KMS aliases" -ForegroundColor Green
} else {
    Write-Host "  ⚠ Found: $kmsAliases" -ForegroundColor Red
}

Write-Host "`nCloudWatch Log Groups:" -ForegroundColor Yellow
$logGroups = aws logs describe-log-groups --query 'logGroups[?contains(logGroupName, `sadcloud`)].logGroupName' --output text
if ([string]::IsNullOrWhiteSpace($logGroups)) {
    Write-Host "  ✓ No sadcloud log groups" -ForegroundColor Green
} else {
    Write-Host "  ⚠ Found: $logGroups" -ForegroundColor Red
}

Write-Host "`nCloudFormation Stacks:" -ForegroundColor Yellow
$cfStacks = aws cloudformation list-stacks --stack-status-filter CREATE_COMPLETE UPDATE_COMPLETE --query 'StackSummaries[?contains(StackName, `sadcloud`)].StackName' --output text
if ([string]::IsNullOrWhiteSpace($cfStacks)) {
    Write-Host "  ✓ No sadcloud stacks" -ForegroundColor Green
} else {
    Write-Host "  ⚠ Found: $cfStacks" -ForegroundColor Red
}

Write-Host "`nEBS Volumes/Snapshots:" -ForegroundColor Yellow
$ebsVolumes = aws ec2 describe-volumes --query 'Volumes[?State!=`deleting`].VolumeId' --output text
$ebsSnapshots = aws ec2 describe-snapshots --owner-ids self --query 'Snapshots[].SnapshotId' --output text
if ([string]::IsNullOrWhiteSpace($ebsVolumes) -and [string]::IsNullOrWhiteSpace($ebsSnapshots)) {
    Write-Host "  ✓ No EBS resources" -ForegroundColor Green
} else {
    if ($ebsVolumes) { Write-Host "  ⚠ Volumes: $(($ebsVolumes.Split().Count)) found" -ForegroundColor Red }
    if ($ebsSnapshots) { Write-Host "  ⚠ Snapshots: $(($ebsSnapshots.Split().Count)) found" -ForegroundColor Red }
}

Write-Host "`nECR Repositories:" -ForegroundColor Yellow
$ecrRepos = aws ecr describe-repositories --query 'repositories[?repositoryName==`sadcloud`].repositoryName' --output text
if ([string]::IsNullOrWhiteSpace($ecrRepos)) {
    Write-Host "  ✓ No sadcloud ECR repos" -ForegroundColor Green
} else {
    Write-Host "  ⚠ Found: $ecrRepos" -ForegroundColor Red
}

Write-Host "`nGlacier Vaults:" -ForegroundColor Yellow
$glacierVaults = aws glacier list-vaults --account-id - --query 'VaultList[?contains(VaultName, `sadcloud`)].VaultName' --output text
if ([string]::IsNullOrWhiteSpace($glacierVaults)) {
    Write-Host "  ✓ No sadcloud Glacier vaults" -ForegroundColor Green
} else {
    Write-Host "  ⚠ Found: $glacierVaults" -ForegroundColor Red
}

Write-Host "`nELB Load Balancers:" -ForegroundColor Yellow
$elbs = aws elb describe-load-balancers --query 'LoadBalancerDescriptions[?contains(LoadBalancerName, `sadcloud`)].LoadBalancerName' --output text
if ([string]::IsNullOrWhiteSpace($elbs)) {
    Write-Host "  ✓ No sadcloud ELBs" -ForegroundColor Green
} else {
    Write-Host "  ⚠ Found: $elbs" -ForegroundColor Red
}

Write-Host "`n========================================" -ForegroundColor Cyan
Write-Host "  CLEANUP COMPLETE!" -ForegroundColor Green
Write-Host "========================================`n" -ForegroundColor Cyan

Write-Host "Để deploy lại, chạy:" -ForegroundColor Cyan
Write-Host "  terraform init" -ForegroundColor White
Write-Host "  terraform apply -var-file='terraform-new-ver.tfvars' -auto-approve" -ForegroundColor White
Write-Host "" 
