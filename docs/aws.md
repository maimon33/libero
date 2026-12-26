# The AWS agent

One Lambda function watches one AWS account. It sleeps, and wakes up every 10 minutes and whenever AWS reports
something that matters. It signs a report to your hub and stops. It only reads.

| Job | When | Reports |
|---|---|---|
| Live alerts | within seconds to a few minutes | root and no-MFA logins, new users, keys and admin rights, CloudTrail or GuardDuty turned off, ports and buckets opened to everyone, GuardDuty findings, large instances or instances in regions you don't use, spot instances taken back, crashed ECS tasks, failed deployments, AWS Health events |
| Security | every hour | the same kind of problems if they are there already: root without MFA, users without MFA, old access keys, public buckets and databases, open ports, no trail |
| Costs | once a day | a day that costs much more than usual, a month over budget, and what each service costs |
| Resources | every 6 hours | unused disks and IP addresses, databases without backups, certificates about to end |

## Install

1. On the page, create a code, choose **AWS account (Lambda)** and copy the command.
2. Run it as an administrator, in one of two places:
   - [AWS CloudShell](https://console.aws.amazon.com/cloudshell/home), where you are signed in already.
   - A terminal on Linux, macOS or WSL with the AWS CLI. Sign in first, for example with `aws sso login`, and add
     `--profile NAME` if you use profiles.

   It asks for the region, shows the account and who you are signed in as, and asks before it makes anything. Pick the
   region you use most. The agent watches the others from there.
3. Compare the fingerprint that it prints with the one on the page, approve the agent, and tick its jobs. It starts at
   its next wake-up, so within 10 minutes.

The script makes a private bucket for the code, the CloudFormation stack `libero`, and a small stack with the same name
in every other region that is turned on. Those only pass events on, so that you also hear about a region that you never
use. The code goes into the stack, the function makes its own key and registers, and the key stays encrypted in
Parameter Store as `/libero/agent-key`.

Options, after the address and the code:

| Option | |
|---|---|
| `--region eu-west-1` | don't ask for the region |
| `--profile work` | use this profile of the AWS CLI, even if there are other keys in the environment |
| `--yes` | don't ask anything, for use in your own scripts. Without `--region` it takes the one that the AWS CLI is set to |
| `--deny costs` | don't give the agent the rights for a job: `security`, `costs`, `resources` or `live`. `--allow` gives them back |
| `--create-trail` | make a CloudTrail trail for all regions, if there is none |
| `--every 30` | wake up every 30 minutes, from 5 to 60 |
| `--one-region` | leave out the other regions |

**Live alerts for logins and changes need CloudTrail.** AWS only passes these events on if a trail records them. The
script tells you if you have none.

## Update

The page tells you when there is a new version. Run this in CloudShell or with the AWS CLI. It finds the
agent's region by itself, or asks:

```sh
curl -fsSL https://raw.githubusercontent.com/maimon33/libero/main/install-aws.sh | sh
```

The agent keeps its identity, jobs and options. The same line with `-s -- --deny costs`, for example, changes what it
may read. To take everything out again, use `-s -- --remove` and delete the agent on the page. A trail that the script
made stays, because it is your record.

## AI

It works as for other agents. Choose a model and a daily credit on the agent's page. The function has no AI key: it
sends a signed request to the hub, and the hub adds the key and stops at the credit. Each issue is explained once, not
on every run. Names in your account, such as those of users and buckets, are part of what the model gets to read.

## What it costs

For one account, at the prices of December 2026. Check yours after the first month.

| | About, each month |
|---|---|
| Costs job: 2 requests a day to Cost Explorer, at $0.01 | $0.60 |
| Lambda: 4,400 short runs with 256 MB | a few cents, or nothing within the free tier |
| Events, Parameter Store, 14 days of logs | cents |
| A trail, if the script makes one | cents for storage. AWS doesn't charge for the first copy of management events |
| AI explanations with Haiku | well under a cent each, and never more than your daily credit |

"Do a full run next time" also asks Cost Explorer again, so each click can cost $0.02.

## Security

- **The IAM role is the limit.** Each job has its own read rights, and the role has only those that you allowed. The hub
  can't change it, so someone who breaks into the hub can't read more than the reports.
- **No data.** It never reads what is in buckets, databases or secrets. It asks whether a bucket is public, not what is
  in it. See [`aws/libero.yaml`](../aws/libero.yaml) for every right.
- **Two things it may write:** its own key in Parameter Store and its own log.
- **Nothing to attack.** The function has no address on the internet. Each report is signed, tied to the time and works
  once.
- **Who can act as the agent:** anyone in the account who may read `/libero/agent-key` or change the function.

## Limits

- The first 10,000 items of each list are checked, and 50 findings of each job are shown.
- AWS can deliver an event late or, rarely, not at all. The hourly check then finds most of these problems anyway.
- An event issue closes by itself when nothing like it happened for a week. Dismiss it earlier if it was you.
- After two missed runs, the hub tells you that the agent went silent.
- One account for each agent. For several accounts, run the script in each.
