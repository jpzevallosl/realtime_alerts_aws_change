# Infra Change Alerts (CDK / TypeScript)

A production-ready AWS CDK project that sends **real-time Slack alerts** whenever users modify AWS resources.  
It listens to **CloudTrail Management Events** via **EventBridge**, posts a compact alert to Slack, and archives the full event to **S3**.

---

## Features

- **EventBridge ➜ Lambda**: Triggers on CloudTrail *management* writes (`readOnly=false`).
- **Human-only filter**: Suppresses most CI/CD & service-linked noise (tunable via env vars).
- **Slack alerts**: Clean Block Kit message with action, service, user, region, time, and **resource ARN/ID**.
- **S3 archive**: Stores `{summary,event}` JSON per alert under date-based prefixes.
- **Least-privilege IAM**: Role and policies composed from JSON templates.
- **Config-as-code**: Event pattern & IAM policies live in `/templates`; Lambda code in `/lambda/src`.
- **Parametrized via `.env`**: No code edits for common changes.

---

## Architecture

```
CloudTrail (Mgmt events, write-only)
        │
        ▼
EventBridge Rule  ──(pattern from /templates/rules)──▶  Lambda (Python 3.12)
                                                        │  - filters automation noise
                                                        │  - posts to Slack
                                                        ▼
                                                     S3 Archive
```

> Note: Some global services (e.g., IAM/STS/CloudFront) commonly publish events in **us-east-1**.  
> Deploy this stack in each region you care about (at least your main region + us-east-1).

---

## Project Layout

```
infra/
  .env.example              # copy to .env and fill values
  bin/app.ts                # CDK app entrypoint
  lib/infra-stack.ts        # CDK stack: S3, IAM, Lambda, EventBridge
  lambda/
    src/
      lambda_function.py    # Python handler (alerts + archive)
  templates/
    iam/
      ModificationAlerts-TrustPolicy.json
      ModificationAlerts-LogsPolicy.json
      ModificationAlerts-S3Policy.json
    rules/
      cloudtrail-mgmt.json  # EventBridge pattern (JSON)
  package.json
  tsconfig.json
  cdk.json
```

---

## Prerequisites

- Node.js 18+ and npm
- AWS CDK v2 (`npm i -g aws-cdk`)
- An AWS account with credentials configured
- Slack **Incoming Webhook** URL (for now kept in `.env`; consider AWS Secrets Manager later)

---

## Quick Start

1) **Clone & configure**
```bash
cd infra
cp .env.example .env
# Edit .env with your account/region, bucket name, Slack webhook, etc.
```

2) **Install and bootstrap**
```bash
npm install
npx cdk bootstrap aws://$ACCOUNT_ID/$REGION
```

3) **Deploy**
```bash
npm run synth
npm run deploy
```

4) **Test**
- Perform a safe change (e.g., add/remove a tag on a Security Group) in the same region.  
- You should see a Slack alert and an object in your S3 prefix.

---

## Environment Variables

All live in `.env`:

| Key | Purpose | Example |
|---|---|---|
| `ACCOUNT_ID` | AWS account to deploy into | `084519502422` |
| `REGION` | AWS region for this stack | `us-east-2` |
| `STACK_NAME` | CDK stack name | `InfraChangeAlerts` |
| `ROLE_NAME` | Lambda execution role name | `ModificationAlertsRole` |
| `LAMBDA_NAME` | Lambda function name | `ModificationAlerts` |
| `BUCKET_NAME` | S3 bucket name for archiving | `iam-securityhub-daily-reports` |
| `USE_EXISTING_BUCKET` | `true` to import an existing bucket, `false` to create | `true` |
| `REPORTS_PREFIX` | S3 prefix to store events | `aws_infraestruture/delete_services/` |
| `SLACK_WEBHOOK_URL` | Slack incoming webhook URL | `https://hooks.slack.com/services/…` |
| `DENY_ISSUER_PREFIXES` | CSV prefixes of session issuers to suppress (CI/CD, service roles) | `AWSServiceRoleFor,AWSCodeDeploy,…` |
| `ALLOW_ISSUER_PREFIXES` | CSV prefixes to never suppress (human/admin roles) | *(optional)* |
| `ALLOWED_EVENT_SOURCES` | CSV list to **whitelist** services at the EventBridge layer | `iam.amazonaws.com,ec2.amazonaws.com` |

> Tip: Start without `ALLOWED_EVENT_SOURCES` to observe, then narrow down to reduce noise & cost.

---

## Templates & Customization

### EventBridge Pattern
- File: `templates/rules/cloudtrail-mgmt.json`
- Default:
```json
{
  "detail-type": ["AWS API Call via CloudTrail"],
  "detail": { "eventCategory": ["Management"], "readOnly": [false] }
}
```
- If you set `ALLOWED_EVENT_SOURCES` in `.env`, the stack will inject:
```json
"detail": {
  "eventCategory": ["Management"],
  "readOnly": [false],
  "eventSource": ["iam.amazonaws.com","ec2.amazonaws.com", "..."]
}
```

### IAM Policies
- **Logs**: `templates/iam/ModificationAlerts-LogsPolicy.json`  
  Scopes to `/aws/lambda/${LAMBDA_NAME}` log group & streams.
- **S3**: `templates/iam/ModificationAlerts-S3Policy.json`  
  Grants `s3:PutObject` to `arn:aws:s3:::${BUCKET_NAME}/*`.

> If your bucket enforces **SSE-KMS with a CMK**, add a KMS policy (e.g., `kms:Encrypt`, `kms:GenerateDataKey`) and update the Lambda code to use that key if needed.

### Lambda Code
- Source: `lambda/src/lambda_function.py`  
- Includes:
  - Human/automation filter (env-driven)
  - Resource ARN/ID extraction (EC2, ELBv2, KMS, SSM, ECR, Secrets Manager, RDS, S3)
  - Slack Block Kit message
  - S3 archival with `AES256` SSE and date-based keys:
    ```
    ${REPORTS_PREFIX}/YYYY/MM/DD/<service>/<action>_<eventId>.json
    ```

---

## Operations

- **Updating code/templates**: edit files, then `npm run deploy`.
- **Multi-region**: deploy once per region (e.g., main region + `us-east-1` for global services).
- **Tuning noise**:
  - Add or remove entries in `DENY_ISSUER_PREFIXES`.
  - Add `ALLOW_ISSUER_PREFIXES` for human admin roles via SSO.
  - Narrow events with `ALLOWED_EVENT_SOURCES`.
  - (Advanced) Further constrain the JSON in `templates/rules/cloudtrail-mgmt.json`.

---

## Troubleshooting

- **No alerts after IAM actions**  
  Many IAM events surface in **us-east-1**. Deploy there, too.
- **Slack errors**  
  Ensure the function has **Internet egress** (keep Lambda **out of a VPC** or provide NAT).  
  Verify `SLACK_WEBHOOK_URL` and that Slack permits the webhook.
- **S3 access denied**  
  Confirm the bucket name matches `.env` and the S3 policy template includes `arn:aws:s3:::${BUCKET_NAME}/*`.  
  If bucket uses CMK, add a KMS policy and, if needed, a bucket policy allowing the role.
- **Too many alerts**  
  Tighten `ALLOWED_EVENT_SOURCES` and/or expand `DENY_ISSUER_PREFIXES`.  
  You can also add EventBridge conditions (e.g., exclude `invokedBy`) directly in the template.

---

## Useful Commands

```bash
# Synthesize CloudFormation
npm run synth

# Deploy (no approval prompts)
npm run deploy

# Destroy the stack
cdk destroy
```

---

## Security Notes

- Treat `SLACK_WEBHOOK_URL` as a secret; prefer **AWS Secrets Manager** or **SSM Parameter Store (SecureString)** in the future.
- IAM is **least-privilege** for Logs & S3. Extend only as required.
- S3 objects are stored with SSE-S3 (`AES256`). For CMK, add KMS permissions/policies.

---

## Sample Test Event (EventBridge → “Send events”)

```json
{
  "detail-type": "AWS API Call via CloudTrail",
  "source": "aws.ec2",
  "detail": {
    "eventCategory": "Management",
    "readOnly": false,
    "eventSource": "ec2.amazonaws.com",
    "eventName": "CreateTags",
    "userIdentity": { "type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/test" },
    "requestParameters": { "groupId": "sg-0123456789abcdef0" }
  },
  "region": "us-east-2",
  "account": "111122223333"
}
```

---

## License
This project is licensed under the **Apache License 2.0** - see the [LICENSE](LICENSE) file for details
