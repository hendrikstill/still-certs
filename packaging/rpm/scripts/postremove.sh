#!/bin/sh
# $1 is 0 on erase, 1 on upgrade; on upgrade, restart a running service onto the new binary.
if [ -d /run/systemd/system ]; then
  systemctl daemon-reload >/dev/null 2>&1 || :
  if [ "$1" -ge 1 ]; then
    systemctl try-restart still-certs.service >/dev/null 2>&1 || :
  fi
fi
exit 0
