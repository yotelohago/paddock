# AWS (read-only discovery)

A hub can list your EC2 instances, with their state and Session Manager
status, next to your other machines. Instances that run the Paddock agent are
matched to their machine (by the instance ID the agent reads locally, or by
private IP); the others show as "no agent".

**Offline alarms know about stopped instances.** When the agent on a matched
instance goes quiet, the hub asks AWS again before alarming: if the instance
is stopped (or stopping, or terminated), that's expected and the offline alarm
doesn't fire; one that already fired resolves. If EC2 says it's running, the
agent's silence is a real problem and the alarm fires as usual. Without
discovery, or when AWS can't be reached, offline alarms work as before.

The hub only **reads**. It calls `ec2:DescribeInstances`,
`ssm:DescribeInstanceInformation` and `sts:GetCallerIdentity` (plus
`sts:AssumeRole` if you set a role). Connecting to instances, starting or
stopping them happens from an admin Mac with your own AWS sign-in, so AWS
CloudTrail shows the person, not the hub.

## Credentials

The hub uses, in order:

1. **What you give it in the app** (Settings → hub → Integrations → AWS):
   - **an access key** for a dedicated, read-only IAM user (recommended
     unless the hub runs on EC2). The hub stores it in
     `<data>/aws-credentials.json` (mode 0600, included in hub backups like
     the hub's TLS key). Replace or remove it there any time.
   - **your Mac's signed-in session** (IAM Identity Center): the app pushes
     temporary credentials, which the hub keeps in memory only and the app
     renews about every hour. Discovery pauses when your Mac is off or the
     session ends. Convenient for trying it out; not for a hub that should run
     on its own.
2. **Environment variables** of the hub: `AWS_ACCESS_KEY_ID`,
   `AWS_SECRET_ACCESS_KEY`, optionally `AWS_SESSION_TOKEN` (each also as
   `*_FILE`, e.g. for container secrets).
3. **The EC2 instance role**, when the hub runs on EC2 (IMDSv2).

Optionally, set a **role ARN** (and an **external ID**) in the app: the hub then
assumes that role with the credentials above. Use this to reach other
accounts, or to keep the hub's own role to `sts:AssumeRole` only.

## AWS accounts on your Mac

The app's vault also holds your AWS profiles (IAM Identity Center, access
keys, or a role assumed from another profile), shared with the other admins of
the hub. **Sign-in sessions are personal**: each Mac signs in for itself and
keeps its session in its Keychain, never in the vault. The app renews the
session, tells you before it ends, and **Sign In** opens your browser (your
company's sign-in page, through AWS).

With **Use with the AWS CLI**, the app adds those profiles to `~/.aws/config`
(in a block it manages, after a backup) with

```ini
credential_process = "/Applications/Paddock.app/Contents/MacOS/paddock" aws credentials --profile NAME
```

so `aws`, Terraform and the SDKs use the session Paddock keeps. `paddock aws
credentials` asks the running app over a socket only your user can open
(`~/Library/Application Support/Paddock/aws.sock`), starts the app if needed,
and waits while you sign in.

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
