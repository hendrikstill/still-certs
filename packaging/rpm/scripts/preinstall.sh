#!/bin/sh
getent group still-certs >/dev/null || groupadd -r still-certs
getent passwd still-certs >/dev/null || \
  useradd -r -g still-certs -d /var/lib/still-certs -s /sbin/nologin -c "still-certs internal CA" still-certs
exit 0
