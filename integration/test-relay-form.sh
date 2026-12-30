#!/bin/bash
set -eu
relay=$(cd "$1" && pwd)
build=$(mktemp -d)
trap 'rm -rf "$build"' EXIT
mvn -nsu -P '!native-image,!linux-packages,!windows-packages,!macos-packages,!amd64-packages,!arm64-packages' compile dependency:build-classpath -Dmdep.outputFile="$build/classpath"
export MAVERICK_FORM_CP="$build:$PWD/target/classes:$(cat "$build/classpath")"
javac -cp "$MAVERICK_FORM_CP" -d "$build" integration/FormLoopback.java
cd "$relay"
npm run paired
