#!/bin/sh
set -eu
service=$1
shift
if /usr/sbin/config-store --service-enabled "$service"; then
 exec "$@"
fi
/bin/s6-svc -d "/run/service/$service"
exit 0
