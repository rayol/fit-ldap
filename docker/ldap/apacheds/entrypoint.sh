#!/bin/sh
# ApacheDS with the suffix o=fit and a private branch for each replica whose password is in $SECRETS.
set -eu
: "${SECRETS:=/run/fit}" "${ADS_HOME:=/opt/apacheds}" "${DATA:=/data}" "${PORT:=3389}" "${LISTEN:=0.0.0.0}"
export ADS_HOME
SETUP_PORT=10389
root_password=$(cat "$SECRETS/root-password")

configure() {
    rm -rf "$DATA/instance"
    mkdir -p "$DATA/instance"
    cp -r "$ADS_HOME/instances/default/." "$DATA/instance/"
    mkdir -p "$DATA/instance/log" "$DATA/instance/run" "$DATA/instance/partitions" "$DATA/instance/cache"
    # The sample partition becomes o=fit. Password policies are disabled: lockouts would depend on which
    # server saw each attempt, and the replicas must always agree.
    context=$(printf 'dn: o=fit\nobjectClass: top\nobjectClass: organization\no: fit\n\n' | base64 | tr -d '\n')
    awk -v context="$context" '
        /^dn:/ { policy = ($0 ~ /ads-pwdId=default/) }
        /^ads-contextentry::/ && example { print "ads-contextentry:: " context; skip = 1; next }
        skip && /^ / { next }
        { skip = 0 }
        /^dn: ads-partitionId=example,ou=partitions/ { example = 1 }
        /^$/ { example = 0 }
        policy && /^ads-enabled:/ { print "ads-enabled: FALSE"; next }
        { print }
    ' "$ADS_HOME/instances/default/conf/config.ldif" | sed \
        -e 's/ads-partitionSuffix: dc=example,dc=com/ads-partitionSuffix: o=fit/' \
        -e 's/^ads-dsaccesscontrolenabled: FALSE/ads-dsaccesscontrolenabled: TRUE/' \
        -e 's/^ads-dsallowanonymousaccess: TRUE/ads-dsallowanonymousaccess: FALSE/' \
        -e 's/^ads-maxSizeLimit: 1000/ads-maxSizeLimit: 10000000/' \
        -e 's/^ads-maxTimeLimit: 15000/ads-maxTimeLimit: 600000/' \
        -e "s/^ads-transportaddress: .*/ads-transportaddress: 127.0.0.1/" \
        > "$DATA/instance/conf/config.ldif"
}

run() {
    exec java ${JAVA_OPTS:-} -Dlog4j.configuration="file:$DATA/instance/conf/log4j.properties" \
        -Dapacheds.log.dir="$DATA/instance/log" \
        -cp "$(find "$ADS_HOME/lib" -name '*.jar' | paste -sd: -)" \
        org.apache.directory.server.UberjarMain "$DATA/instance"
}

ldap() {
    tool=$1; shift
    "$tool" -x -H "ldap://127.0.0.1:$SETUP_PORT" -D uid=admin,ou=system "$@"
}

branch() {
    replica=$1; password=$2; name="r${replica#replica}"
    cat <<LDIF
dn: cn=$replica,o=fit
changetype: add
objectClass: organizationalRole
objectClass: simpleSecurityObject
cn: $replica
userPassword: $password

dn: ou=$name,o=fit
changetype: add
objectClass: organizationalUnit
ou: $name

dn: ou=$name,o=fit
changetype: modify
add: administrativeRole
administrativeRole: accessControlSpecificArea

dn: cn=access,ou=$name,o=fit
changetype: add
objectClass: subentry
objectClass: accessControlSubentry
cn: access
subtreeSpecification: {}
prescriptiveACI: { identificationTag "$name", precedence 10, authenticationLevel simple, itemOrUserFirst userFirst: { userClasses { name { "cn=$replica,o=fit" } }, userPermissions { { protectedItems { entry, allUserAttributeTypesAndValues }, grantsAndDenials { grantAdd, grantBrowse, grantRead, grantRemove, grantModify, grantRename, grantExport, grantImport, grantReturnDN, grantCompare, grantFilterMatch, grantDiscloseOnError } } } } }

LDIF
}

if [ ! -e "$DATA/ready" ]; then
    echo "Preparing ApacheDS"
    configure
    run >"$DATA/setup.log" 2>&1 &
    pid=$!
    until ldap ldapsearch -w secret -b '' -s base >/dev/null 2>&1; do
        kill -0 $pid || { cat "$DATA/setup.log"; exit 1; }
        sleep 1
    done
    {
        # RFC 2307 (posixAccount) comes disabled
        printf 'dn: cn=nis,ou=schema\nchangetype: modify\nreplace: m-disabled\nm-disabled: FALSE\n\n'
        for file in "$SECRETS"/replica*-password; do
            branch "$(basename "$file" -password)" "$(cat "$file")"
        done
        printf 'dn: uid=admin,ou=system\nchangetype: modify\nreplace: userPassword\nuserPassword: %s\n\n' "$root_password"
    } | ldap ldapmodify -w secret >/dev/null
    kill $pid
    wait $pid || true
    # the configuration now lives in a partition, where the final port has to be set
    grep -rl "^ads-systemport: $SETUP_PORT\$" "$DATA/instance/conf" | xargs sed -i "s/^ads-systemport: $SETUP_PORT\$/ads-systemport: $PORT/"
    touch "$DATA/ready"
fi
# the address may change whenever the container is recreated
grep -rl '^ads-transportaddress:' "$DATA/instance/conf" | xargs sed -i "s/^ads-transportaddress: .*/ads-transportaddress: $LISTEN/"
echo "ApacheDS is up"
run
