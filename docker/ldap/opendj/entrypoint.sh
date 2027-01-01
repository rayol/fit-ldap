#!/bin/sh
# OpenDJ with the suffix o=fit and a private branch for each replica whose password is in $SECRETS.
set -eu
: "${SECRETS:=/run/fit}" "${DJ_DIST:=/opt/opendj}" "${DATA:=/data}" "${PORT:=3389}" "${LISTEN:=0.0.0.0}" "${ADMIN_PORT:=4444}"
export OPENDJ_JAVA_ARGS="${JAVA_OPTS:--Xmx512m}"
HOME_DIR=$DATA/opendj

tree() {
    printf 'dn: o=fit\nobjectClass: top\nobjectClass: organization\no: fit\n\n'
    for file in "$SECRETS"/replica*-password; do
        replica=$(basename "$file" -password)
        name=r${replica#replica}
        cat <<LDIF
dn: cn=$replica,o=fit
objectClass: top
objectClass: organizationalRole
objectClass: simpleSecurityObject
cn: $replica
userPassword: $(cat "$file")
ds-privilege-name: password-reset
ds-privilege-name: unindexed-search
ds-rlim-size-limit: 0
ds-rlim-lookthrough-limit: 0
ds-rlim-time-limit: 0

dn: ou=$name,o=fit
objectClass: top
objectClass: organizationalUnit
ou: $name
aci: (targetattr="*")(version 3.0; acl "$name"; allow(all, import, export) userdn="ldap:///cn=$replica,o=fit";)

LDIF
    done
}

if [ ! -e "$DATA/ready" ]; then
    echo "Preparing OpenDJ"
    rm -rf "$HOME_DIR"
    cp -r "$DJ_DIST" "$HOME_DIR"
    "$HOME_DIR/setup" --cli --no-prompt --acceptLicense --doNotStart --skipPortCheck \
        --hostname localhost --ldapPort "$PORT" --adminConnectorPort "$ADMIN_PORT" --baseDN o=fit \
        --rootUserDN 'cn=Directory Manager' --rootUserPasswordFile "$SECRETS/root-password" >"$DATA/setup.log" 2>&1 ||
        { cat "$DATA/setup.log"; exit 1; }
    # Replicas send passwords already hashed. The default global ACIs, which let anyone read any branch
    # and users change their own entries, are dropped.
    grep -viE '^ds-cfg-global-aci:.*acl "(Anonymous read access|Self entry modification|Self entry read|User-Visible operational attributes)"' \
        "$HOME_DIR/config/config.ldif" |
        sed 's/^ds-cfg-allow-pre-encoded-passwords: false/ds-cfg-allow-pre-encoded-passwords: true/' > "$DATA/config.new"
    cat "$DATA/config.new" > "$HOME_DIR/config/config.ldif"
    tree > "$DATA/tree.ldif"
    "$HOME_DIR/bin/import-ldif" --offline --includeBranch o=fit --backendID userRoot \
        --ldifFile "$DATA/tree.ldif" >>"$DATA/setup.log" 2>&1 || { cat "$DATA/setup.log"; exit 1; }
    rm "$DATA/tree.ldif"
    touch "$DATA/ready"
fi
# the address may change whenever the container is recreated; the administration port stays local
awk -v listen="$LISTEN" '
    /^dn:/ { address = ($0 ~ /^dn: cn=LDAP Connection Handler,/) ? listen : "127.0.0.1" }
    /^ds-cfg-listen-address:/ { print "ds-cfg-listen-address: " address; next }
    { print }
' "$HOME_DIR/config/config.ldif" > "$DATA/config.new"
cat "$DATA/config.new" > "$HOME_DIR/config/config.ldif"
rm "$DATA/config.new"
echo "OpenDJ is up"
exec "$HOME_DIR/bin/start-ds" --nodetach --quiet
