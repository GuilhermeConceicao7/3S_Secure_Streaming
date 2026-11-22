#!/bin/sh
# Compiles everything into ./out (JDK 17+, no external libraries)
set -e
cd "$(dirname "$0")/.."
rm -rf out && mkdir out
javac -d out common/*.java streamserver/*.java streamproxy/*.java tools/*.java
echo "built into ./out"
