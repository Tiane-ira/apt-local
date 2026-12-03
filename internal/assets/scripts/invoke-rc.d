#!/bin/sh
# Rootless invoke-rc.d shim respecting policy-rc.d (exit 101 = action forbidden).
if [ -x /usr/sbin/policy-rc.d ]; then
  /usr/sbin/policy-rc.d "$@"
  rc=$?
  if [ "$rc" -eq 101 ]; then
    exit 0
  fi
fi
exit 0
