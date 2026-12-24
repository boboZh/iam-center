#!/bin/sh
set -eu
cd "$(dirname "$0")/../../server"
mvn -q compile dependency:build-classpath -Dmdep.outputFile=target/admin-classpath.txt
cp="target/classes:$(cat target/admin-classpath.txt)"
javac -proc:none -cp "$cp" -d target/admin-tests ../deploy/InitPlatformAdmin.java ../deploy/tests/InitPlatformAdminTest.java
java -cp "target/admin-tests:$cp" InitPlatformAdminTest
