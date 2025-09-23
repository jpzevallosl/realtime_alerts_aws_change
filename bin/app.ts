import 'source-map-support/register';
import * as cdk from 'aws-cdk-lib';
import * as dotenv from 'dotenv';
import { InfraChangeAlertsStack } from '../lib/infra-stack';

dotenv.config();

const app = new cdk.App();

new InfraChangeAlertsStack(app, process.env.STACK_NAME || 'InfraChangeAlerts', {
  env: {
    account: process.env.ACCOUNT_ID,
    region: process.env.REGION || 'us-east-2',
  },
});

