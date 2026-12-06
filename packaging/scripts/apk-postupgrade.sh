#!/bin/sh
# The running supervise-daemon keeps the command line of the init script it was started
# from, so restart a started service to pick up the new binary and init script.
command -v rc-service >/dev/null 2>&1 || exit 0
rc-service --ifstarted underlay restart
exit 0
