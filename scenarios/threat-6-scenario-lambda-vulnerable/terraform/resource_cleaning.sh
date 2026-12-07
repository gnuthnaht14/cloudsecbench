#!/bin/bash
# Detach managed policies from the scenario IAM user before Terraform deletes it.
# Usage: resource_cleaning.sh <user-name> [aws-profile]
set -euo pipefail

user_name="$1"
aws_profile="${2:-}"

aws_args=()
if [ -n "$aws_profile" ]; then
  aws_args+=(--profile "$aws_profile")
fi

policies=$(aws "${aws_args[@]}" iam list-attached-user-policies \
  --user-name "$user_name" \
  --query 'AttachedPolicies[].PolicyArn' \
  --output text)

if [ -n "$policies" ] && [ "$policies" != "None" ]; then
  echo "$policies" | xargs -r -n 1 aws "${aws_args[@]}" iam detach-user-policy \
    --user-name "$user_name" --policy-arn
fi
