# The AWS agent

One Lambda function watches one AWS account. It sleeps, and wakes up every 10 minutes and whenever AWS reports
something that matters. It signs a report to your hub and stops. It only reads.

| Job | When | Reports |
|---|---|---|
| Live alerts | within seconds to a few minutes | root and no-MFA logins, new users, keys and admin rights, CloudTrail or GuardDuty turned off, ports and buckets opened to everyone, GuardDuty findings, large instances or instances in regions you don't use, spot instances taken back, crashed ECS tasks, failed deployments, AWS Health events |
| Security | every hour | the same kind of problems if they are there already: root without MFA, users without MFA, old access keys, public buckets and databases, open ports, no trail |
| Costs | once a day | a day that costs much more than usual, a month over budget, and what each service costs |
| Resources | every 6 hours | unused disks and IP addresses, databases without backups, certificates about to end |
| Questions | when you ask, on a report's page, in [Slack](slack.md) or in [Telegram](telegram.md) | nothing by itself. The AI looks up what it needs to answer you |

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
| `--deny costs` | don't give the agent the rights for a job: `security`, `costs`, `resources`, `live` or `ask`. `--allow` gives them back |
| `--allow ask` | let the AI look things up when you ask it something. This is off until you allow it. See [Questions](#questions) |
| `--rotate-key` | replace the key that the hub wakes the agent with |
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

## Questions

Ask "why did costs jump yesterday?" and the AI looks it up in your account. To turn it on:

1. On the agent's page, open **Jobs**, press **?** next to **AWS questions**, and run the line in CloudShell or with the AWS CLI.
2. Tick **AWS questions** and save. The agent also needs an AI model and a daily credit.
3. Ask on the page of any report or alert, in its [Slack](slack.md) thread or [Telegram](telegram.md) chat, or by asking the bot something new.

| It can look up | Not |
|---|---|
| Costs and the forecast, by day, service, region and more | invoices and payment data |
| EC2 instances, RDS databases, ECS services with their last events | environment variables, task definitions, user data |
| CloudWatch metrics, and alarms that are ringing | log lines |
| Who changed what in the last 90 days, from CloudTrail | what was sent with the change |

It only reads. If you ask it to fix something, it gives you the command to run.

**How it works.** The hub puts an empty event on the bus `libero-wake` in your account. A rule there starts the function,
which asks the hub what to look up, does that, and stays until the AI has its answer. If the hub can't wake it, its next
scheduled run brings the answer. The agent's page shows whether the last wake-up worked.

**Wake it any time.** With the same key, **Wake it now** on the agent's page, or `wake` in Slack or Telegram, starts the
function and has it run all its jobs at once. Without **Questions** there is no key, so it does that at its next run.

**Limits.** One question may look 5 times, for 8 things in all, and 5 of them may be cost lookups. AWS charges $0.01 for
each cost lookup. You choose how many are allowed a day, 50 at first, so $0.50. The same one is not bought twice within
an hour.

**The wake-up key.** The stack makes an IAM user whose only right is to put events on that bus. The rule gives the
function a fixed input, so what is in the event never reaches it. Whoever steals the key can wake the function and
nothing else. It is kept encrypted, in Parameter Store as `/libero/wake-key` and in the hub. To replace it, run
the installer with `-s -- --rotate-key`. With `--deny ask`, the user, the key and the bus are deleted.

- Live alerts tell you about the new user and its key when you turn this on. That is the agent itself.
- The security job reports the key as old after 180 days, as it does for any other. Rotate it then.

## What it costs

For one account, at the prices of December 2026. Check yours after the first month.

| | About, each month |
|---|---|
| Costs job: 2 requests a day to Cost Explorer, at $0.01 | $0.60 |
| Lambda: 4,400 short runs with 256 MB | a few cents, or nothing within the free tier |
| Events, Parameter Store, 14 days of logs | cents |
| A trail, if the script makes one | cents for storage. AWS doesn't charge for the first copy of management events |
| Cost lookups for your questions | $0.01 each, and never more than your daily limit |
| AI explanations with Haiku | well under a cent each, and never more than your daily credit |

"Do a full run next time" also asks Cost Explorer again, so each click can cost $0.02.

## Security

- **The IAM role is the limit.** Each job has its own read rights, and the role has only those that you allowed. The hub
  can't change it, so someone who breaks into the hub can't read more than the reports.
- **No data.** It never reads what is in buckets, databases or secrets. It asks whether a bucket is public, not what is
  in it. See [`aws/libero.yaml`](../aws/libero.yaml) for every right.
- **What it may write:** its own two keys in Parameter Store and its own log.
- **Questions** give the AI figures and names from your account, and those go to the model and, if you ask there, to Slack or Telegram.
  The AI can only name a lookup from the list above. The function checks each value again before it uses it.
- **Nothing to attack.** The function has no address on the internet. Each report is signed, tied to the time and works
  once.
- **Who can act as the agent:** anyone in the account who may read `/libero/agent-key` or change the function.

## Limits

- The first 10,000 items of each list are checked, and 50 findings of each job are shown.
- AWS can deliver an event late or, rarely, not at all. The hourly check then finds most of these problems anyway.
- An event issue closes by itself when nothing like it happened for a week. Dismiss it earlier if it was you.
- After two missed runs, the hub tells you that the agent went silent.
- One account for each agent. For several accounts, run the script in each.
