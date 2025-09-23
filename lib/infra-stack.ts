import {
  Stack, StackProps, Duration, aws_s3 as s3, aws_lambda as lambda,
  aws_iam as iam, aws_events as events, aws_events_targets as targets,
} from 'aws-cdk-lib';
import { Construct } from 'constructs';
import * as fs from 'fs';
import * as path from 'path';

function loadTemplateJson(relPath: string, replacements: Record<string, string>) {
  const full = path.join(__dirname, '..', relPath);
  let txt = fs.readFileSync(full, 'utf8');
  Object.entries(replacements).forEach(([k, v]) => {
    const re = new RegExp(`\\$\\{${k}\\}`, 'g');
    txt = txt.replace(re, v);
  });
  return JSON.parse(txt);
}

export class InfraChangeAlertsStack extends Stack {
  constructor(scope: Construct, id: string, props?: StackProps) {
    super(scope, id, props);

    // ---------- ENV ----------
    const account = process.env.ACCOUNT_ID!;
    const region = Stack.of(this).region;
    const lambdaName = process.env.LAMBDA_NAME || 'ModificationAlerts';
    const roleName = process.env.ROLE_NAME || 'ModificationAlertsRole';
    const bucketName = process.env.BUCKET_NAME!;
    const useExistingBucket = (process.env.USE_EXISTING_BUCKET || 'true').toLowerCase() === 'true';
    const reportsPrefix = process.env.REPORTS_PREFIX || 'aws_infraestruture/delete_services/';
    const slackWebhookUrl = process.env.SLACK_WEBHOOK_URL || '';
    const denyPrefixes = process.env.DENY_ISSUER_PREFIXES || '';
    const allowPrefixes = process.env.ALLOW_ISSUER_PREFIXES || '';
    const allowedEventSources = (process.env.ALLOWED_EVENT_SOURCES || '')
      .split(',')
      .map(s => s.trim())
      .filter(Boolean);

    // ---------- S3 bucket (importar o crear) ----------
    let reportsBucket: s3.IBucket;
    if (useExistingBucket) {
      reportsBucket = s3.Bucket.fromBucketName(this, 'ReportsBucketImport', bucketName);
    } else {
      reportsBucket = new s3.Bucket(this, 'ReportsBucket', {
        bucketName,
        versioned: true,
        blockPublicAccess: s3.BlockPublicAccess.BLOCK_ALL,
        enforceSSL: true
      });
    }

    // ---------- IAM: políticas desde plantillas ----------
    const reps = { ACCOUNT_ID: account, REGION: region, LAMBDA_NAME: lambdaName, BUCKET_NAME: bucketName };

    const logsDocJson = loadTemplateJson('templates/iam/ModificationAlerts-LogsPolicy.json', reps);
    const logsDoc = iam.PolicyDocument.fromJson(logsDocJson);
    const logsManaged = new iam.ManagedPolicy(this, 'LogsManagedPolicy', {
      managedPolicyName: `${lambdaName}-LogsPolicy`,
      document: logsDoc
    });

    const s3DocJson = loadTemplateJson('templates/iam/ModificationAlerts-S3Policy.json', reps);
    const s3Doc = iam.PolicyDocument.fromJson(s3DocJson);
    const s3Managed = new iam.ManagedPolicy(this, 'S3ManagedPolicy', {
      managedPolicyName: `${lambdaName}-S3Policy`,
      document: s3Doc
    });

    // ---------- IAM: Role desde JSON de trust (usamos L1 CfnRole + import para adjuntar policies) ----------
    const trust = loadTemplateJson('templates/iam/ModificationAlerts-TrustPolicy.json', reps);
    const cfnRole = new iam.CfnRole(this, 'ExecRoleRaw', {
      roleName,
      assumeRolePolicyDocument: trust
    });

    const execRole = iam.Role.fromRoleArn(this, 'ExecRole', cfnRole.attrArn, { mutable: true });
    execRole.addManagedPolicy(logsManaged);
    execRole.addManagedPolicy(s3Managed);

    // ---------- Lambda ----------
    const fn = new lambda.Function(this, 'ModificationAlertsFn', {
      functionName: lambdaName,
      runtime: lambda.Runtime.PYTHON_3_12,
      handler: 'lambda_function.lambda_handler',
      code: lambda.Code.fromAsset(path.join(__dirname, '..', 'lambda', 'src')),
      role: execRole,
      timeout: Duration.seconds(30),
      environment: {
        SLACK_WEBHOOK_URL: slackWebhookUrl,
        REPORTS_BUCKET: reportsBucket.bucketName,
        REPORTS_PREFIX: reportsPrefix,
        LOG_LEVEL: 'INFO',
        DENY_ISSUER_PREFIXES: denyPrefixes,
        ALLOW_ISSUER_PREFIXES: allowPrefixes
      }
    });

    // ---------- EventBridge Rule (desde plantilla JSON) ----------
    const rulePattern = loadTemplateJson('templates/rules/cloudtrail-mgmt.json', reps);

    // Si definen ALLOWED_EVENT_SOURCES en .env, lo inyectamos
    if (allowedEventSources.length) {
      rulePattern.detail = rulePattern.detail || {};
      rulePattern.detail.eventSource = allowedEventSources;
    }

    const rule = new events.Rule(this, 'CloudTrailMgmtRule', {
      description: 'AWS API Call via CloudTrail (management writes) → Lambda',
      eventPattern: rulePattern
    });

    rule.addTarget(new targets.LambdaFunction(fn, {
      retryAttempts: 2,
      maxEventAge: Duration.hours(2)
    }));

  }
}

