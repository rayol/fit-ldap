#!/bin/sh
# 389 Directory Server: dscontainer creates the instance in /data; prepare.py sets up the suffix o=fit.
set -eu
python3 /prepare.py &
exec /usr/lib/dirsrv/dscontainer -r
