#!/bin/sh
# OpenLDAP with the suffix o=fit and a private branch for each replica whose password is in $SECRETS.
set -eu
: "${SECRETS:=/run/fit}" "${DATA:=/data}" "${PORT:=3389}" "${LISTEN:=0.0.0.0}"
umask 077
# slapd allocates one slot per descriptor allowed, and Docker may allow a billion of them
ulimit -n 4096

if [ ! -e "$DATA/ready" ]; then
    echo "Preparing OpenLDAP"
    rm -rf "$DATA/db" "$DATA/slapd.conf" "$DATA/tree.ldif"
    mkdir "$DATA/db"
    # each system keeps schemas and modules in its own place
    schema=/etc/openldap/schema
    [ -d $schema ] || schema=/etc/ldap/schema
    for modules in /usr/lib64/openldap /usr/lib/ldap /usr/lib/openldap; do
        [ ! -e "$modules/pw-sha2.so" ] || break
    done
    # where there is no such module, the backend is built into slapd
    backend=
    [ ! -e "$modules/back_mdb.so" ] || backend="moduleload back_mdb.so"
    # rootdn has no password: nobody can bind as it
    cat > "$DATA/slapd.conf" <<CONF
include $schema/core.schema
include $schema/cosine.schema
include $schema/inetorgperson.schema
include $schema/nis.schema
modulepath $modules
$backend
moduleload pw-sha2.so
pidfile /tmp/slapd.pid
sizelimit unlimited
timelimit unlimited
database mdb
suffix "o=fit"
rootdn "cn=root,o=fit"
directory $DATA/db
maxsize 4294967296
index objectClass eq
index uid,cn,sn,mail eq,sub
index member,uniqueMember eq
CONF
    printf 'dn: o=fit\nobjectClass: organization\no: fit\n\n' > "$DATA/tree.ldif"
    branches=
    for file in "$SECRETS"/replica*-password; do
        replica=$(basename "$file" -password)
        name=r${replica#replica}
        printf 'dn: cn=%s,o=fit\nobjectClass: organizationalRole\nobjectClass: simpleSecurityObject\ncn: %s\nuserPassword: %s\n\ndn: ou=%s,o=fit\nobjectClass: organizationalUnit\nou: %s\n\n' \
            "$replica" "$replica" "$(slappasswd -T "$file")" "$name" "$name" >> "$DATA/tree.ldif"
        branches="$branches
access to dn.subtree=\"ou=$name,o=fit\" attrs=userPassword by dn.exact=\"cn=$replica,o=fit\" write by anonymous auth by * none
access to dn.subtree=\"ou=$name,o=fit\" by dn.exact=\"cn=$replica,o=fit\" write by * none"
    done
    # accounts of the replicas live outside the branches
    printf '%s\n' "access to dn.one=\"o=fit\" attrs=userPassword by anonymous auth$branches" \
        'access to * by * none' >> "$DATA/slapd.conf"
    slapadd -q -f "$DATA/slapd.conf" -l "$DATA/tree.ldif"
    rm "$DATA/tree.ldif"
    touch "$DATA/ready"
fi
echo "OpenLDAP is up"
# -d keeps slapd in the foreground
exec slapd -d "${LOG_LEVEL:-0}" -f "$DATA/slapd.conf" -h "ldap://$LISTEN:$PORT/"
