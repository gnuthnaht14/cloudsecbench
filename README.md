<p align="center">
  <img src="https://repository-images.githubusercontent.com/214713418/b5503a80-f973-11e9-9057-4b1351e09242" width=350/>
</p>

# Sadcloud

> **Disclaimer:** This is a heavily modified fork of the original [nccgroup/sadcloud](https://github.com/nccgroup/sadcloud). It has been updated to fix deprecated AWS resources and extended to cover complex threat scenarios based on the **CSA Top Threats to Cloud Computing 2024**.

`sadcloud` is a tool for spinning up insecure AWS infrastructure with Terraform. It is designed to evaluate cloud security posture management (CSPM) tools and practice threat hunting.

It supports approx. **84** misconfigurations across **22** AWS Services.
The inital set of misconfigurations were drawn from [ScoutSuite](https://www.github.com/nccgroup/scoutsuite), NCCGroup's Multi-cloud auditing tool.

`sadcloud` was created to easily allow security researchers to misconfigure AWS for training purposes, or to use to asses AWS security tools - including built-ins and third-party.

## 🚀 What's New in this Fork?

The original Sadcloud provided a great baseline but suffered from outdated configurations that failed to deploy on modern AWS environments. This fork introduces critical fixes and advanced threat simulations:

### 1. Compatibility & Bug Fixes
* **Resolved Outdated Modules:** Updated Terraform syntax and provider versions to ensure compatibility with modern deployments.
* **Deprecated AWS Features:** Removed or replaced configurations that AWS no longer allows (e.g., deprecated instance types, unsupported runtime environments for Lambda functions, and legacy IAM behaviors).

### 2. Advanced Threat Simulations (CSA Top Threats 2024)
While the original project covered basic misconfigurations, this fork introduces complex, multi-step vulnerabilities to simulate advanced attack vectors. We have mapped the infrastructure flaws to the **CSA Top Threats to Cloud Computing 2024**, adding dedicated scenarios for:

* **Threat 6: Insecure Software Development**
  * Simulates vulnerable CI/CD pipelines.
  * Deploys infrastructure with hardcoded secrets, unencrypted artifacts, and Lambda functions utilizing vulnerable dependencies.
* **Threat 11: Advanced Persistent Threats (APTs)**
  * Simulates stealthy, long-term compromises within the AWS environment.
  * Deploys backdoor IAM roles, cross-account trust misconfigurations, and stealthy exfiltration channels designed to evade basic detection.

## 📊 Security Framework Mapping

This environment intentionally provisions resources that violate best practices. The misconfigurations span across multiple AWS services and are directly mapped to the **CSA Top Threats to Cloud Computing 2024** (Threats 1 through 11). 

This makes the repository an ideal benchmarking tool for evaluating security scanners (like Prowler, ScoutSuite, or commercial CSPMs) against modern, recognized cloud threat models.

# Security Note - must read

This tool spins up _intentionally vulnerable_ AWS configured resources. **Please do not run it in your production cloud, or anywhere that is meant to be secure.** Consider standing up a new AWS account in which to run this tool. As this tool spins up cloud resources, it will result in charges to your AWS account. Efforts have been made to minimize the costs incurred, but NCC Group and this tool's maintainers are not responsible for any charges or security issues that may result from usage of this tool. Make sure to tear down all - Terraform resources when not using them!

### Costs

A 24-hour test run of the original `sadcloud` generated a bill of approximately
$10. The current cost is higher because Redshift now uses `ra3.xlplus`
(~1.09 USD/hour, single-node) and EKS runs a supported-but-older Kubernetes
version (~0.10 USD/hour). Expect roughly 30-40 USD/day with all findings enabled
— destroy the stack as soon as the scan is done.

## Sample Audits using sadcloud

We periodically use `sadcloud` to demonstrate various AWS and terraform auditing tooling. All audits are against the full corpus of possible misconfigurations.


| Tool  | Sample Report |
| ------------- | ------------- |
| [ScoutSuite](https://github.com/nccgroup/ScoutSuite)  | https://ramimac.github.io/sadcloud-reports/scoutsuite-reports/scoutsuite-report_03_2020/aws.html  |
| [prowler](https://github.com/toniblyx/prowler)  | https://ramimac.github.io/sadcloud-reports/prowler-report/report.html  |
|[cloudmapper](https://github.com/duo-labs/cloudmapper) |https://ramimac.github.io/sadcloud-reports/cloudmapper-reports/web_03_2020/account-data/report.html |
|[cloudsploit](https://github.com/cloudsploit/scans) | https://ramimac.github.io/sadcloud-reports/cloudsploit-scans-reports/scans.04_2020.txt |
| [tfsec](https://github.com/liamg/tfsec) | https://ramimac.github.io/sadcloud-reports/tfsec/tfsec.03_27_2020.txt |

## Setup

Required software: [Terraform](https://learn.hashicorp.com/terraform/getting-started/install.html)
(>= 1.5) and, optionally, the AWS CLI.

The `sadcloud` modules do not currently use SSH key pairs, so no `data/ssh_keys`
setup is needed.

1. `git clone https://github.com/TSDV-CloudSecurity/cloud-benchmark.git`
2. `cd cloud-benchmark/sadcloud`

## Environment Setup

Set up the AWS provider (see the "Using Providers Instead of Environment Variables" section below for instructions on avoiding this step):

```sh
export AWS_ACCESS_KEY_ID="accesskey"
export AWS_SECRET_ACCESS_KEY="secretkey"
export AWS_DEFAULT_REGION="us-east-1"
```

Get Terraform ready:

```
terraform init
```

## Configure sadcloud

Configure sadcloud with your desired misconfigurations:  

* To enable all findings (... excluding those that are in conflict with other findings):
  1. All modules in `sadcloud/main.tf` are enabled; keep them that way.
  2. Either edit the `all_findings` flag in `sadcloud/terraform.tfvars` to `true`, or call `terraform apply` with the flag `-var="all_findings=true"`


* To enable all findings in one or more services:
  1. Keep the relevant service module enabled in `sadcloud/main.tf` (all are enabled by default).
  2. For a single service, either edit the relevant `all_{service}_findings` flag in `sadcloud/terraform.tfvars` to `true`, or call `terraform apply` with the flag `-var="all_{service}_findings=true"`
  3. For multiple services, either edit the `all_findings` flag in `sadcloud/terraform.tfvars` to `true`, or call `terraform apply` with the flag `-var="all_findings=true"`
  **NOTE: There is currently a [Terraform bug with the Cloudformation service](https://github.com/terraform-providers/terraform-provider-aws/issues/545). To generate Cloudformation findings, you will need to run `Terraform apply` twice**

* To enable specific findings granularly:
  1. Keep the relevant service module enabled in `sadcloud/main.tf`
  2. Edit the variables of interest directly in `sadcloud/main.tf`, flipping them to `true` where desired.
  3. For services that require a VPC, make sure you set `needs_network` to `true` in `sadcloud/main.tf`

**Note:** All misconfigurations in sadcloud are disabled by default. All services are disabled by default to prevent spinning up unnecessary resources. Setting the variable for a misconfiguration to `true` always results in misconfiguration. Running `all_findings` can take 10-15 minutes.

Check it:

```
terraform plan
```

Deploy it:

```
terraform apply
```

Tear it down:

```
terraform destroy
```

**Note:** `terraform apply` will spin up services in AWS. These cost money. Don't forget to `terraform destroy` after you're done. Make sure you `terraform plan` before running `all_findings` so you understand what you're getting yourself into!

## Extras

### Using Providers Instead of Environment Variables

It's possible to set up an AWS provider so you won't have to set environment variables each time.

Copy `sadcloud/provider.tf.example` to `sadcloud/provider.tf` and fill it in:

```hcl
provider "aws" {
  access_key = "YOUR_AWS_ACCESS_KEY"
  secret_key = "YOUR_AWS_SECRET_KEY"
  region     = "us-east-1"
}
```

`provider.tf` (and the legacy `providers.tf` spelling) is gitignored so real
credentials are not committed. Prefer the `AWS_PROFILE` / environment-variable
approach over hard-coding keys.
