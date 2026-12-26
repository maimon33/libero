#!/bin/sh
# Packs the AWS agent into dist/: the code for Lambda and the CloudFormation template.
set -eu
cd "$(dirname "$0")/.."
version=${VERSION:-$(git describe --tags --always --dirty 2>/dev/null || echo dev)}
mkdir -p dist
rm -f dist/libero-aws-lambda.zip
(cd aws/lambda && zip -qX ../../dist/libero-aws-lambda.zip ./*.mjs)
{ echo "# version $version"; cat aws/libero.yaml; } >dist/libero-aws.yaml
echo "built dist/libero-aws-lambda.zip and dist/libero-aws.yaml"
