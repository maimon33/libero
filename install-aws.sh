#!/bin/sh
# Installs, updates or removes the Libero agent in an AWS account. Run it in AWS CloudShell, where you are signed in already,
# or on your own computer (Linux, macOS or WSL) with the AWS CLI. It shows the account and asks before it changes anything.
#   curl -fsSL https://raw.githubusercontent.com/maimon33/libero/main/install-aws.sh | sh -s -- HUB CODE
# Options:
#   --region REGION           where the agent lives. Without it, the script asks
#   --profile NAME            a profile of the AWS CLI to use
#   --allow JOB, --deny JOB   security, costs, resources, live or ask. Decides what the agent's IAM role may read.
#   --rotate-key              replace the key that the hub wakes the agent with
#   --create-trail            make a CloudTrail trail if the account has none. Live alerts for logins and changes need one.
#   --one-region              don't watch events in the other regions
#   --every MINUTES           how often it wakes up, 5 to 60 (10 at first)
#   --yes                     don't ask
#   --remove                  remove everything this script made
# To update, run it again without HUB and CODE. What you leave out stays as it was.
set -eu

main() {
  stack=libero
  hub="" code="" trail="" one="" yes="" remove="" rotate="" set_params="" region="" profile=""
  while [ $# -gt 0 ]; do
    case "$1" in
      --allow | --deny)
        case "${2:-}" in
          security) key=AllowSecurity ;; costs) key=AllowCosts ;; resources) key=AllowResources ;; live) key=AllowLive ;; ask) key=AllowAsk ;;
          *) die "$1 needs security, costs, resources, live or ask" ;;
        esac
        [ "$1" = --allow ] && value=yes || value=no
        set_params="$set_params $key=$value"
        shift
        ;;
      --every)
        echo "${2:-}" | grep -Eq '^[0-9]+$' && [ "$2" -ge 5 ] && [ "$2" -le 60 ] || die "--every needs a number from 5 to 60"
        set_params="$set_params EveryMinutes=$2"
        shift
        ;;
      --region)
        region="${2:-}"
        region_name "$region" || die "--region needs a region, such as eu-west-1"
        shift
        ;;
      --profile)
        profile="${2:-}"
        [ -n "$profile" ] || die "--profile needs a name"
        shift
        ;;
      --create-trail) trail=yes ;;
      --rotate-key) rotate=yes ;;
      --one-region) one=yes ;;
      --yes) yes=yes ;;
      --remove) remove=yes ;;
      -*) # A code is random, so it can start with a dash too.
        [ -n "$hub" ] && [ -z "$code" ] && [ "${#1}" -eq 43 ] || die "unknown option $1"
        code="$1"
        ;;
      *) if [ -z "$hub" ]; then hub="$1"; else code="$1"; fi ;;
    esac
    shift
  done
  [ -z "$hub" ] || echo "$hub" | grep -Eq '^https://[A-Za-z0-9.-]+$' || die "give the agents' address from the page, such as https://libero-hub.YOUR-ACCOUNT.workers.dev"
  [ -z "$code" ] || echo "$code" | grep -Eq '^[A-Za-z0-9_-]{43}$' || die "that is not a code"
  command -v aws >/dev/null || die "the AWS CLI is not installed. Install it, or run this in AWS CloudShell"

  export AWS_PAGER=""
  if [ -n "$profile" ]; then
    # Keys in the environment would win over the profile, and this would run in another account than the one asked for.
    unset AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN AWS_REGION AWS_DEFAULT_REGION
    export AWS_PROFILE="$profile"
  fi
  usual="${AWS_REGION:-${AWS_DEFAULT_REGION:-$(aws configure get region 2>/dev/null || true)}}"
  region_name "$usual" || usual=""
  in_use "${region:-${usual:-us-east-1}}"
  who=$(aws sts get-caller-identity --query '[Account,Arn]' --output text) || die "you are not signed in to AWS. Sign in with the AWS CLI, for example with: aws sso login"
  account=$(echo "$who" | cut -f1)
  who=$(echo "$who" | cut -f2 | cut -d: -f6)
  name=$(aws iam list-account-aliases --query 'AccountAliases[0]' --output text 2>/dev/null) || name=""
  case "$name" in "" | None) name="$account" ;; *) name="$account ($name)" ;; esac
  echo "AWS account $name, signed in as $who"

  if [ -z "$region" ]; then
    # An update finds the agent by itself if it is in the usual region, or if that one passes events on to it.
    if [ -z "$hub$code" ] && [ -n "$usual" ] && home=$(home_region); then
      region="${home:-$usual}"
    else
      ask_region
    fi
  fi
  in_use "$region"
  bucket="libero-$account-$region"
  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT

  exists=""
  home=$(home_region) && exists=yes
  [ -z "$home" ] || die "this account has an agent already, in $home. Run this again with --region $home"

  if [ -n "$remove" ]; then
    [ -n "$exists" ] || die "there is no agent in $region"
    ask "Remove the Libero agent from account $name, region $region?"
    remove_all
    return
  fi

  if [ -z "$exists" ]; then
    [ -n "$hub" ] && [ -n "$code" ] || die "there is no agent in $region. A new one needs the address and a code, so copy the whole line from the page. If it is in another region, add --region"
    ask "Install the Libero agent in account $name, region $region? It only reads."
  else
    ask "Update the Libero agent in account $name, region $region?"
  fi

  from="${LIBERO_RELEASE:-https://github.com/maimon33/libero/releases/latest/download}"
  for file in libero-aws-lambda.zip libero-aws.yaml SHA256SUMS; do
    curl -fsSL -o "$tmp/$file" "$from/$file" || die "could not download $file"
  done
  for file in libero-aws-lambda.zip libero-aws.yaml; do
    want=$(awk -v f="$file" '$2 == f { print $1 }' "$tmp/SHA256SUMS")
    [ "${#want}" -eq 64 ] && [ "$(sum "$tmp/$file")" = "$want" ] || die "the download is damaged"
  done
  version=$(sed -n 's/^# version //p' "$tmp/libero-aws.yaml")

  # Lambda takes its code from a bucket in its own region. Asking for the owner keeps out a stranger's bucket with this name.
  if ! aws s3api head-bucket --bucket "$bucket" --expected-bucket-owner "$account" >/dev/null 2>&1; then
    echo "Making the bucket $bucket for the agent's code"
    if [ "$region" = us-east-1 ]; then
      aws s3api create-bucket --bucket "$bucket" >/dev/null
    else
      aws s3api create-bucket --bucket "$bucket" --create-bucket-configuration "LocationConstraint=$region" >/dev/null
    fi
    aws s3api put-public-access-block --bucket "$bucket" --expected-bucket-owner "$account" \
      --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
  fi
  key="lambda-$(sum "$tmp/libero-aws-lambda.zip" | cut -c1-16).zip"
  aws s3api put-object --bucket "$bucket" --key "$key" --body "$tmp/libero-aws-lambda.zip" --expected-bucket-owner "$account" >/dev/null

  logging=$(has_trail)
  if [ "$logging" = no ] && [ -n "$trail" ]; then
    set_params="$set_params CreateTrail=yes"
  fi
  if [ -n "$rotate" ]; then
    serial=$(aws cloudformation describe-stacks --stack-name $stack --query "Stacks[0].Parameters[?ParameterKey=='WakeKeySerial'].ParameterValue|[0]" --output text 2>/dev/null) || serial=""
    echo "$serial" | grep -Eq '^[0-9]+$' || die "this agent has no wake-up key yet. Allow questions first, with --allow ask"
    set_params="$set_params WakeKeySerial=$((serial + 1))"
  fi
  [ -z "$hub" ] || set_params="$set_params Hub=$hub"
  [ -z "$code" ] || set_params="$set_params Code=$code"
  echo "Working on the stack in $region. This takes a minute or two."
  # shellcheck disable=SC2086 # the values were checked above and hold no spaces
  if ! deploy "$region" $set_params CodeBucket="$bucket" CodeKey="$key" Version="$version"; then
    aws cloudformation describe-stack-events --stack-name $stack --output text \
      --query "StackEvents[?ResourceStatus=='CREATE_FAILED'||ResourceStatus=='UPDATE_FAILED'].[LogicalResourceId,ResourceStatusReason]" | head -5 >&2 || true
    # A stack that failed on its first try can only be deleted.
    if [ -z "$exists" ]; then
      aws cloudformation delete-stack --stack-name $stack || true
      aws cloudformation wait stack-delete-complete --stack-name $stack || true
    fi
    die "the stack failed. The reason is above. If the code was refused, make a new one on the page and run this again"
  fi

  live=$(aws cloudformation describe-stacks --stack-name $stack --query "Stacks[0].Parameters[?ParameterKey=='AllowLive'].ParameterValue|[0]" --output text)
  if [ -z "$one" ] && [ "$live" = yes ]; then
    other_regions
  fi

  echo
  if [ "$logging" = no ] && [ -z "$trail" ] && [ "$live" = yes ]; then
    echo "note: this account has no CloudTrail trail for all regions, so live alerts for logins and changes won't come."
    echo "      To make one, run this script again with --create-trail. AWS charges only for its storage, usually cents."
  fi
  if [ -z "$exists" ] || [ -n "$code" ]; then
    echo "Fingerprint: $(aws cloudformation describe-stacks --stack-name $stack --query "Stacks[0].Outputs[?OutputKey=='Fingerprint'].OutputValue|[0]" --output text)"
    echo "If the page shows the same one, approve the agent there and tick its jobs. It starts at its next wake-up."
  else
    echo "Updated to $version."
  fi
}

region_name() { echo "$1" | grep -Eq '^[a-z]{2}(-[a-z]+)+-[0-9]$'; }

in_use() { export AWS_REGION="$1" AWS_DEFAULT_REGION="$1"; }

# Prints the agent's region if the stack here only passes events on to it. Fails if there is no stack here.
home_region() {
  found=$(aws cloudformation describe-stacks --stack-name $stack --query "Stacks[0].Parameters[?ParameterKey=='HomeRegion'].ParameterValue|[0]" --output text 2>/dev/null) || return 1
  [ "$found" = None ] || echo "$found"
}

ask_region() {
  if [ -n "$yes" ]; then
    [ -n "$usual" ] || die "no region is set. Add --region, such as --region eu-west-1"
    region="$usual"
    return
  fi
  on=$(aws ec2 describe-regions --query 'Regions[].RegionName' --output text 2>/dev/null | tr '\t' '\n' | sort) || on=""
  echo "The agent lives in one region and watches all of them. Pick the one you use most."
  while :; do
    say "Region${usual:+ [$usual]}, or ? for a list: "
    hear
    region="${answer:-$usual}"
    if [ "$region" = "?" ]; then
      echo "$on"
    elif ! region_name "$region"; then
      echo "That is not a region. Type one such as eu-west-1."
    elif [ -n "$on" ] && ! echo "$on" | grep -qx "$region"; then
      echo "$region is not turned on in this account."
    else
      return 0
    fi
  done
}

# macOS has shasum, and only its newer versions have sha256sum.
sum() { if command -v sha256sum >/dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1; }

deploy() { # REGION NAME=VALUE...
  in="$1"
  shift
  aws cloudformation deploy --region "$in" --stack-name $stack --template-file "$tmp/libero-aws.yaml" \
    --capabilities CAPABILITY_IAM --no-fail-on-empty-changeset --parameter-overrides "$@" >"$tmp/deploy-$in" 2>&1 || {
    tail -3 "$tmp/deploy-$in" >&2
    return 1
  }
}

regions() { aws ec2 describe-regions --query 'Regions[].RegionName' --output text | tr '\t' '\n' | grep -vx "$region"; }

# An attacker may work in a region that you never use, so events are passed on from all of them.
other_regions() {
  echo "Adding the event rules in your other regions"
  for other in $(regions); do
    deploy "$other" "HomeRegion=$region" >"$tmp/log-$other" 2>&1 || echo "$other" >>"$tmp/failed" &
  done
  wait
  [ ! -f "$tmp/failed" ] || echo "note: not possible in: $(tr '\n' ' ' <"$tmp/failed"). Events there are not seen live. Run this again to retry."
}

has_trail() {
  for arn in $(aws cloudtrail describe-trails --query 'trailList[?IsMultiRegionTrail].TrailARN' --output text 2>/dev/null); do
    in=$(echo "$arn" | cut -d: -f4)
    if [ "$(aws cloudtrail get-trail-status --region "$in" --name "$arn" --query IsLogging --output text 2>/dev/null)" = True ]; then
      echo yes
      return
    fi
  done
  echo no
}

remove_all() {
  for other in $(regions); do
    (
      home=$(aws cloudformation describe-stacks --region "$other" --stack-name $stack --query "Stacks[0].Parameters[?ParameterKey=='HomeRegion'].ParameterValue|[0]" --output text 2>/dev/null) || exit 0
      [ "$home" != "$region" ] || aws cloudformation delete-stack --region "$other" --stack-name $stack
    ) &
  done
  wait
  aws cloudformation delete-stack --stack-name $stack
  aws cloudformation wait stack-delete-complete --stack-name $stack || die "the stack could not be deleted. Look at it in the CloudFormation console"
  if aws s3api head-bucket --bucket "$bucket" --expected-bucket-owner "$account" >/dev/null 2>&1; then
    aws s3 rm --quiet --recursive "s3://$bucket/"
    aws s3api delete-bucket --bucket "$bucket" --expected-bucket-owner "$account"
  fi
  echo "Removed. If this script made a CloudTrail trail, it is still there, because it is your record of who did what."
  echo "Delete the agent on the page too."
}

ask() {
  [ -z "$yes" ] || return 0
  say "$1 [y/N] "
  hear
  case "$answer" in y | Y | yes) ;; *) die "stopped" ;; esac
}

# The script itself comes in through the pipe, so questions go to the terminal.
say() { (printf '%s' "$1" >/dev/tty) 2>/dev/null || die "there is no terminal to ask you. Add --region and --yes"; }

hear() { read -r answer </dev/tty || die "stopped"; }

die() {
  echo "error: $1" >&2
  exit 1
}

# Last line, so a download that stops halfway runs nothing.
main "$@"
