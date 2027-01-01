#!/bin/sh
# 389 Directory Server: dscontainer creates the instance in /data; prepare.py sets up the suffix o=fit and then
# stops the server, which starts again listening only on $LISTEN.
set -eu
: "${LISTEN:=0.0.0.0}"
if [ -e /data/ready ]; then
    # the address may change whenever the container is recreated
    sed -i -e '/^nsslapd-\(secure\)\{0,1\}listenhost:/d' \
        -e "s/^nsslapd-port: .*/&\nnsslapd-listenhost: $LISTEN\nnsslapd-securelistenhost: 127.0.0.1/" /data/config/dse.ldif
    echo "389DS is up"
else
    python3 /ldap/prepare.py &
fi
for directory in /usr/libexec/dirsrv /usr/lib/dirsrv; do
    [ ! -e $directory/dscontainer ] || exec $directory/dscontainer -r
done
echo "dscontainer not found" >&2
exit 1
