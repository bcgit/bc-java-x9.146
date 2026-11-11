#!/bin/sh
# Shared by bc-qtls-server.sh / bc-qtls-client.sh: locate java, make sure the classes are built,
# and run org.bouncycastle.tls.examples.X9146QtlsDemo against the Gradle class directories.
#
# Environment:
#   JAVA_HOME          JDK used to run the demo, and to drive Gradle when a build is needed
#                      (the build itself needs JDK 25+, see docs/claude/build-and-test.md).
#   BC_QTLS_REBUILD=1  force "./gradlew :misc:classes" even if the classes exist.

BC_ROOT=$(cd "$(dirname "$0")/../.." && pwd)

if [ -n "$JAVA_HOME" ]; then
    JAVA="$JAVA_HOME/bin/java"
else
    JAVA=java
fi

DEMO_CLASS="$BC_ROOT/misc/build/classes/java/main/org/bouncycastle/tls/examples/X9146QtlsDemo.class"

if [ "$BC_QTLS_REBUILD" = "1" ] || [ ! -f "$DEMO_CLASS" ]; then
    echo "bc-qtls: building :misc:classes ..." >&2
    (cd "$BC_ROOT" && BC_JDK25="${BC_JDK25:-$JAVA_HOME}" ./gradlew -q :misc:classes) >&2 || {
        echo "bc-qtls: build failed (is JAVA_HOME a JDK 25+?)" >&2
        exit 2
    }
fi

CP="$BC_ROOT/misc/build/classes/java/main"
CP="$CP:$BC_ROOT/tls/build/classes/java/main"
CP="$CP:$BC_ROOT/pkix/build/classes/java/main"
CP="$CP:$BC_ROOT/util/build/classes/java/main"
CP="$CP:$BC_ROOT/prov/build/classes/java/main"
CP="$CP:$BC_ROOT/prov/build/resources/main"

bc_qtls_run()
{
    exec "$JAVA" -cp "$CP" org.bouncycastle.tls.examples.X9146QtlsDemo "$@"
}
