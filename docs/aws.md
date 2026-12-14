# AWS (read-only discovery)

A hub can list your EC2 instances, with their state and Session Manager
status, next to your other machines. Instances that run the Paddock agent are
matched to their machine (by the instance ID the agent reads locally, or by
private IP); the others show as "no agent".

The hub only **reads**. It calls `ec2:DescribeInstances`,
`ssm:DescribeInstanceInformation` and `sts:GetCallerIdentity` (plus
`sts:AssumeRole` if you set a role). Connecting to instances, starting or
stopping them happens from an admin Mac with your own AWS sign-in, so AWS
CloudTrail shows the person, not the hub.

## Credentials

The hub never stores AWS keys. It uses, in order:

1. **Environment variables** of the hub: `AWS_ACCESS_KEY_ID`,
   `AWS_SECRET_ACCESS_KEY`, optionally `AWS_SESSION_TOKEN` (each also as
   `*_FILE`, e.g. for container secrets).
2. **The EC2 instance role**, when the hub runs on EC2 (IMDSv2).

Optionally, set a **role ARN** (and an **external ID**) in the app: the hub then
assumes that role with the credentials above. Use this to reach other
accounts, or to keep the hub's own role to `sts:AssumeRole` only.

## The IAM policy

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Sid": "PaddockReadOnlyDiscovery",
    "Effect": "Allow",
    "Action": ["ec2:DescribeInstances", "ssm:DescribeInstanceInformation"],
    "Resource": "*"
  }]
}
```

`GET /api/v1/aws/policy` returns the same document; the app shows it with a
Copy button.

## Turning it on

In the app: Settings → *hub* → Integrations → AWS: choose the regions,
optionally the role ARN and external ID, and turn it on. The hub refreshes
every 5 minutes and when you click Refresh.

A hub started with `PADDOCK_OFFLINE` never contacts AWS.
