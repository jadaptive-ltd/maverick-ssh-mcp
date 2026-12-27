#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
mvn -q compile dependency:build-classpath -DincludeScope=runtime -Dmdep.outputFile=target/relay-cp
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
cp docker/relay/Dockerfile docker/relay/maverick "$stage/"
cp -R target/classes "$stage/"
mkdir "$stage/lib"
tr ':' '\n' <target/relay-cp | while IFS= read -r jar || [ -n "$jar" ]; do
    [ ! -e "$stage/lib/${jar##*/}" ] || exit 1
    cp "$jar" "$stage/lib/"
done
chmod -R a+rX "$stage/classes" "$stage/lib"
docker build -t "${1:-maverick-ssh-mcp:relay-preview}" "$stage"
