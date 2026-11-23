#!/bin/sh
# Compiles everything into ./out (JDK 17+, BouncyCastle in lib/)
set -e
cd "$(dirname "$0")/.."
rm -rf out && mkdir out
javac -cp "lib/*" -d out common/*.java streamserver/*.java streamproxy/*.java authserver/*.java tools/*.java
echo "built into ./out"
