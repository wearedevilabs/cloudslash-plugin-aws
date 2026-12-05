# CloudSlash AWS Provider Plugin (`v2.2.0`)

Official Amazon Web Services (AWS) provider plugin for [CloudSlash Horizon](https://cloudslash.dev). Maps **42+ AWS services (60+ resource types)** into a unified CRN dependency graph with monthly on-demand USD cost estimates, security & waste findings, live `RenderDetail` & safe `Remediate` actions, and **strict per-service fault isolation**.

## Fault-Isolation Architecture

Every service collector runs inside an isolated worker boundary (`internal/scan/runner.go`) with:
- **Per-collector 45-second timeout** (`context.WithTimeout`) so a slow or throttled AWS endpoint never stalls the scan.
- **Panic containment** (`defer recover()`) so an unexpected AWS API response or nil-pointer edge case in one service can never crash the plugin.
- **Typed Smithy error classification** (`denied`, `unsupported`, `timeout`, `panicked`, `error`): if IAM denies a service, a region does not support a service, or AWS changes an endpoint contract, **only that single collector records a scoped warning** while every other AWS service finishes normally.

## Mapped AWS Services (36+ Services / 50+ Resource Types)

| Domain | Services & Resource Types |
| --- | --- |
| **Compute** | EC2 Instances (with CloudWatch CPU), Auto Scaling Groups, Lambda Functions, SageMaker Notebooks & Endpoints |
| **Containers** | EKS Clusters / Nodegroups / Fargate Profiles, ECS Clusters & Services, ECR Repositories |
| **Networking & Edge** | VPCs, Subnets, Security Groups, Internet Gateways, Route Tables, Transit Gateways, NAT Gateways, Elastic IPs, ALB/NLB Load Balancers, Route 53 Hosted Zones & Health Checks, CloudFront Distributions, API Gateway (REST v1 + HTTP/WS v2), WAFv2 Web ACLs (Regional + CloudFront) |
| **Storage** | S3 Buckets (encryption, versioning, lifecycle, multipart), EBS Volumes & Snapshots, EFS File Systems, AWS Backup Vaults |
| **Databases & Analytics** | RDS Instances, Aurora DB Clusters, Manual RDS Snapshots, DynamoDB Tables, ElastiCache Clusters, Redshift Clusters, OpenSearch Domains, AWS Glue Jobs |
| **Messaging & Workflows** | SQS Queues, SNS Topics, Step Functions State Machines, EventBridge Buses & Rules, Kinesis Data Streams |
| **Identity & Security** | IAM Users (MFA + access key age), IAM Roles, Customer-Managed Policies, KMS CMKs (rotation & status), Secrets Manager Secrets, ACM Certificates, Cognito User Pools |
| **Observability & Ops** | CloudWatch Metrics, CloudWatch Alarms, CloudWatch Log Groups, CloudTrail Trails, SSM Parameter Store |

## Built-In Cost Estimation & Provider Findings

In addition to CloudSlash Core's `cel-go` policy engine, the AWS plugin ships with built-in monthly USD cost estimation and actionable provider-side findings:
- Idle EC2 instances, unattached EBS volumes, legacy `gp2` volumes, unassociated Elastic IPs, aged manual RDS snapshots (>90d)
- Publicly accessible RDS databases, open `0.0.0.0/0` sensitive Security Group ports (`22`, `3389`, `3306`, `5432`, `6379`, `27017`)
- IAM users without MFA or with access keys older than 90 days
- Unencrypted SQS queues, KMS CMKs without automatic rotation, unused Secrets Manager secrets (>180d)
- Never-expiring CloudWatch Log Groups, unmounted EFS file systems, ECR repositories without lifecycle policies, expiring/unused ACM certificates

## Install via CloudSlash CLI

```bash
cs plugin install aws
cs doctor
cs scan
```

## Standalone Build & Test

```bash
go test -v ./...
go build -o cloudslash-plugin-aws .
./cloudslash-plugin-aws --version
```

## License

MIT — fork it, extend it, and keep it in sync as AWS ships new services.
