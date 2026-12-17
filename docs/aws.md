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
     unless the hub runs on EC2). **Create Read-Only User…** makes one with
     your own sign-in: the IAM user `/paddock/paddock-hub-<hub name>`, the
     inline policy below (or, when you set a role ARN, permission to assume
     only that role), and an access key that goes straight to the hub (the
     app keeps no copy). It never deletes keys: if the user already has two,
     delete one in the IAM console first. The hub stores the key in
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

## From the app, with your own sign-in

These run on your Mac with your AWS profile, never through the hub:

- **Open Shell**: a Session Manager shell in Terminal (AWS CLI v2 and the
  Session Manager plugin; the app offers to install both with Homebrew).
- **SSH…** (Linux): `ssh` tunnelled through Session Manager
  (`AWS-StartSSHSession`), so port forwarding, `scp` and editors' remote
  modes work with no open port. The app makes a key for that connection
  only, offers it to the instance for 60 seconds with EC2 Instance Connect,
  and deletes it when the session ends; without Instance Connect on the
  image, ssh tries your own keys. The user (`ec2-user`, `ubuntu`, `admin`)
  is guessed from the OS Session Manager reports and can be changed.
- **Start / Stop**, and **Install Paddock Agent…** on Linux and Windows
  instances (Run Command; it can turn on Session Manager's Default Host
  Management for the region). Linux runs `install.sh`; Windows downloads the
  MSI for the instance's architecture, checks it against
  `checksums-msi.txt` and installs it, which enrolls the agent.

## Launch templates and Auto Scaling

Settings → *hub* → Integrations → **Enrollment tokens** → **Create User
Data…** makes a named enrollment token that lasts 30 days to a year and
enrolls up to the number of machines you choose, plus the user data for a
launch template: a shell script for cloud-init on Linux, a `<powershell>`
block for EC2Launch on Windows. Each instance started from the template
installs the agent and enrolls on first boot. If the hub is on a tailnet,
give it a **reusable, ephemeral** Tailscale key, so terminated instances
leave the tailnet on their own.

User data is not secret: anyone who can describe the instance, and any
process on it, can read the token. Keep its lifetime reasonable. The same
list shows every token that can still enroll machines (uses, last use,
expiry), and **Revoke…** stops new enrollments with it; machines it already
enrolled keep their own credentials. Over the API: `GET
/api/v1/enrollment-tokens` and `DELETE /api/v1/enrollment-tokens/{id}`
(creation takes an optional `label`).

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
