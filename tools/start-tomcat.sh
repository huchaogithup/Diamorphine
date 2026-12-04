#!/bin/sh
# Foreground Tomcat launcher for the Diamorphine HIDS test harness.
#
# call_usermodehelper passes no arguments and sets only HOME and PATH,
# so this script must be self-contained.  The defaults match the Debian
# tomcat10 package layout; adjust CATALINA_HOME/CATALINA_BASE for other
# installations.
#
# Configure the connector for the port passed as hide_port.

CATALINA_HOME="${CATALINA_HOME:-/usr/share/tomcat10}"
CATALINA_BASE="${CATALINA_BASE:-/var/lib/tomcat10}"

export CATALINA_HOME CATALINA_BASE

# Optional: unique JVM comm so the harness never hides or kills other
# JVMs.  Create the symlink first:
#   ln -s "$(readlink -f /usr/bin/java)" /opt/hids-test/bin/tomcat-java
if [ -x /opt/hids-test/bin/tomcat-java ]; then
	export _RUNJAVA=/opt/hids-test/bin/tomcat-java
fi

exec "$CATALINA_HOME/bin/catalina.sh" run
