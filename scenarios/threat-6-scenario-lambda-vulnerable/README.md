> **Lab-only, intentionally insecure.** This scenario provisions a deliberately
> vulnerable Lambda-based privilege-escalation path (CSA Top Threats 2024 —
> **Threat 6: Insecure Software Development**) for defensive training. Deploy it
> **only** in a throwaway, isolated AWS account and tear it down with
> `terraform destroy` when done.

## Deploy (throwaway lab account only)

```bash
cd scenarios/threat-6-scenario-lambda-vulnerable/terraform

# Optional: if you prefer a provider file over AWS_* environment variables
cp provider.tf.example provider.tf

# Required variables: profile (may stay empty), cgid, region
cp terraform.tfvars.example terraform.tfvars
# edit cgid/profile/region

terraform init
terraform plan
terraform apply
```

**Prerequisites:** Terraform >= 1.5 and the **AWS CLI** — the destroy-time hook
(`resource_cleaning.sh`) uses it to detach managed policies before the IAM user
is deleted. If `profile` is empty, the AWS CLI uses the standard credential
chain (`AWS_*` env vars, instance role, etc.).

## Scenario Resources

- 1 IAM User
- 1 IAM Role
- 1 Lambda
- 1 Secret

## Scenario Start(s)

1. IAM User

## Scenario Goal(s)

Find the scenario's secret.

## Summary

In this scenario, you start as the iam user. You will assume a role with more privileges, discover a 
lambda function that applies policies to users, and exploit a vulnerability in the function to escalate 
the privileges of the bilbo user in order to search for secrets.

## Exploitation Route(s)

![Lucidchart Diagram](exploitation_route.png "Exploitation Route")

## Walkthrough - IAM User `bilbo-<cgid>`

1. Get permissions for the iam user.
2. List all roles.
3. List lambdas to identify the target lambda.
4. Look at the lambda source code.
5. Assume the lambda invoker role.
6. Craft an injection payload to send through the CLI.
7. Base64 encode that payload. The single quote injection character is not compatible with the aws cli command otherwise.
8. Invoke the policy applier lambda function, passing the name of the bilbo user and the injection payload.
9. Now that iam user is an admin, use credentials for that user to list secrets from secretsmanager.

## Detection & Mitigation

The root cause is insecure development practice: a Lambda that builds an IAM
policy from untrusted input, over-broad role trust, and secrets reachable once a
principal is escalated. Defenders should be able to catch each link in the chain.

### Signals to detect

| Step | API calls | Detection |
| --- | --- | --- |
| Role discovery / assume | `iam:ListRoles`, `sts:AssumeRole` | Alert on `AssumeRole` into a higher-privilege role from an unexpected principal. |
| Injection via Lambda | `lambda:InvokeFunction` then `iam:PutUserPolicy` / `AttachUserPolicy` | Alert when a Lambda execution role grants **admin-level** permissions to an IAM user; GuardDuty `PrivilegeEscalation:IAMUser/*`. |
| Secret access | `secretsmanager:ListSecrets`, `GetSecretValue` | Alert on secret reads by a principal/role that does not normally touch Secrets Manager. |

### Mitigations

- **Validate and parameterise input** in the policy-applier Lambda; never
  interpolate caller-supplied strings into a policy document or shell command
  (this is the injection flaw). Use the IAM APIs with fixed, reviewed policies.
- **Least privilege on the Lambda execution role:** it should not be able to
  attach arbitrary admin policies to arbitrary users.
- **Scope role trust policies** so only intended principals can assume them.
- **No hard-coded secrets** in source/artifacts; scan the pipeline with a secret
  scanner (e.g. `gitleaks`, `trufflehog`) and fail the build on hits.
- **Encrypt artifacts** and pin/scan dependencies (SCA) so vulnerable packages in
  the Lambda bundle are caught before deploy.
