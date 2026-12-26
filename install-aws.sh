#!/bin/sh
# Installs, updates or removes the Libero agent in an AWS account. Made for AWS CloudShell, where you are signed in already.
#   curl -fsSL https://raw.githubusercontent.com/maimon33/libero/main/install-aws.sh | sh -s -- HUB CODE
# Options:
#   --allow JOB, --deny JOB   security, costs, resources or live. Decides what the agent's IAM role may read.
#   --create-trail            make a CloudTrail trail if the account has none. Live alerts for logins and changes need one.
#   --one-region              don't watch events in the other regions
#   --every MINUTES           how often it wakes up, 5 to 60 (10 at first)
#   --yes                     don't ask
#   --remove                  remove everything this script made
# To update, run it again without HUB and CODE. What you leave out stays as it was.
set -eu

main() {
  stack=libero
  hub="" code="" trail="" one="" yes="" remove="" set_params=""
  while [ $# -gt 0 ]; do
    case "$1" in
      --allow | --deny)
        case "${2:-}" in
          security) key=AllowSecurity ;; costs) key=AllowCosts ;; resources) key=AllowResources ;; live) key=AllowLive ;;
          *) die "$1 needs security, costs, resources or live" ;;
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
      --create-trail) trail=yes ;;
      --one-region) one=yes ;;
      --yes) yes=yes ;;
      --remove) remove=yes ;;
      -*) die "unknown option $1" ;;
      *) if [ -z "$hub" ]; then hub="$1"; else code="$1"; fi ;;
    esac
    shift
  done
  [ -z "$hub" ] || echo "$hub" | grep -Eq '^https://[A-Za-z0-9.-]+$' || die "give the agents' address from the page, such as https://libero-hub.YOUR-ACCOUNT.workers.dev"
  [ -z "$code" ] || echo "$code" | grep -Eq '^[A-Za-z0-9_-]{43}$' || die "that is not a code"
  command -v aws >/dev/null || die "the AWS CLI is not installed. Run this in AWS CloudShell"

  account=$(aws sts get-caller-identity --query Account --output text) || die "you are not signed in to AWS"
  region="${AWS_REGION:-${AWS_DEFAULT_REGION:-$(aws configure get region || true)}}"
  [ -n "$region" ] || die "no region is set. Run: export AWS_REGION=eu-west-1"
  export AWS_REGION="$region" AWS_DEFAULT_REGION="$region" AWS_PAGER=""
  bucket="libero-$account-$region"
  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT

  exists=""
  home=$(aws cloudformation describe-stacks --stack-name $stack --query "Stacks[0].Parameters[?ParameterKey=='HomeRegion'].ParameterValue|[0]" --output text 2>/dev/null) && exists=yes
  if [ -n "$exists" ] && [ -n "$home" ] && [ "$home" != None ]; then
    die "the agent lives in $home. Run: export AWS_REGION=$home"
  fi

  if [ -n "$remove" ]; then
    [ -n "$exists" ] || die "there is no agent in $region"
    ask "Remove the Libero agent from account $account?"
    remove_all
    return
  fi

  if [ -z "$exists" ]; then
    [ -n "$hub" ] && [ -n "$code" ] || die "a new agent needs the address and a code. Copy the whole line from the page"
    ask "Install the Libero agent in account $account, region $region? It only reads."
  else
    ask "Update the Libero agent in account $account, region $region?"
  fi

  from="${LIBERO_RELEASE:-https://github.com/maimon33/libero/releases/latest/download}"
  for file in libero-aws-lambda.zip libero-aws.yaml SHA256SUMS; do
    curl -fsSL -o "$tmp/$file" "$from/$file" || die "could not download $file"
  done
  (cd "$tmp" && grep -E ' (libero-aws-lambda.zip|libero-aws.yaml)$' SHA256SUMS >sums && [ "$(wc -l <sums)" -eq 2 ] && sha256sum -c --quiet sums) || die "the download is damaged"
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
  key="lambda-$(sha256sum "$tmp/libero-aws-lambda.zip" | cut -c1-16).zip"
  aws s3api put-object --bucket "$bucket" --key "$key" --body "$tmp/libero-aws-lambda.zip" --expected-bucket-owner "$account" >/dev/null

  logging=$(has_trail)
  if [ "$logging" = no ] && [ -n "$trail" ]; then
    set_params="$set_params CreateTrail=yes"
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
  printf '%s [y/N] ' "$1" >/dev/tty
  read -r answer </dev/tty
  case "$answer" in y | Y | yes) ;; *) die "stopped" ;; esac
}

die() {
  echo "error: $1" >&2
  exit 1
}

# Last line, so a download that stops halfway runs nothing.
main "$@"
