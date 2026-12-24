#!/bin/sh
set -eu
cd "$(dirname "$0")/../server"
mvn -q compile dependency:build-classpath -Dmdep.outputFile=target/admin-classpath.txt
exec java -cp "target/classes:$(cat target/admin-classpath.txt)" ../deploy/InitPlatformAdmin.java
