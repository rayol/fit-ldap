"""Creates in 389 Directory Server the suffix o=fit and a private branch for each replica with a password in $SECRETS."""
import glob
import os
import signal
import sys
import time

import ldap
import ldap.modlist

SOCKET = 'ldapi://%2fdata%2frun%2fslapd-localhost.socket'
READY = '/data/ready'
# written by dscontainer once the instance exists; before that, the socket belongs to a temporary server
CREATED = '/data/config/container.inf'


def connect():
    for _ in range(300):
        try:
            if not os.path.exists(CREATED):
                raise ldap.SERVER_DOWN
            connection = ldap.initialize(SOCKET)
            connection.sasl_external_bind_s()
            return connection
        except ldap.LDAPError:
            time.sleep(1)
    sys.exit('389DS did not respond')


def encode(attributes):
    return {name: [v.encode() for v in (values if isinstance(values, list) else [values])]
            for name, values in attributes.items()}


def add(connection, dn, attributes):
    try:
        connection.add_s(dn, ldap.modlist.addModlist(encode(attributes)))
    except ldap.ALREADY_EXISTS:  # an earlier attempt was interrupted
        pass


def replace(connection, dn, attributes):
    connection.modify_s(dn, [(ldap.MOD_REPLACE, name, values) for name, values in encode(attributes).items()])


def main():
    connection = connect()
    # Replicas send passwords already hashed; schema, limits and policies are theirs too.
    replace(connection, 'cn=config', {
        'nsslapd-allow-hashed-passwords': 'on',
        'nsslapd-enable-upgrade-hash': 'off',  # would replace the hash stored by the replica at login
        'nsslapd-allow-anonymous-access': 'off',
        'nsslapd-sizelimit': '-1',
        'nsslapd-timelimit': '-1',
        'nsslapd-accesslog-logging-enabled': 'off',
        'nsslapd-dynamic-plugins': 'on',
    })
    # refuses accents in uid and mail, which the other servers accept
    replace(connection, 'cn=7-bit check,cn=plugins,cn=config', {'nsslapd-pluginEnabled': 'off'})
    database = 'cn=ldbm database,cn=plugins,cn=config'
    replace(connection, 'cn=config,' + database, {
        'nsslapd-lookthroughlimit': '-1',
        'nsslapd-idlistscanlimit': '2147483646',
    })
    add(connection, 'cn=userroot,' + database, {
        'objectClass': ['top', 'extensibleObject', 'nsBackendInstance'],
        'cn': 'userroot', 'nsslapd-suffix': 'o=fit',
    })
    add(connection, 'cn="o=fit",cn=mapping tree,cn=config', {
        'objectClass': ['top', 'extensibleObject', 'nsMappingTree'],
        'cn': 'o=fit', 'nsslapd-state': 'backend', 'nsslapd-backend': 'userroot',
    })
    add(connection, 'o=fit', {'objectClass': ['top', 'organization'], 'o': 'fit'})
    for path in sorted(glob.glob(os.environ.get('SECRETS', '/run/fit') + '/replica*-password')):
        replica = os.path.basename(path)[:-len('-password')]
        branch = 'r' + replica[len('replica'):]
        with open(path, encoding='utf-8') as file:
            password = file.read().strip()
        account = f'cn={replica},o=fit'
        add(connection, account, {
            'objectClass': ['top', 'organizationalRole', 'simpleSecurityObject'],
            'cn': replica, 'userPassword': password,
            'nsSizeLimit': '-1', 'nsTimeLimit': '-1', 'nsLookThroughLimit': '-1', 'nsIdleTimeout': '-1',
        })
        add(connection, f'ou={branch},o=fit', {
            'objectClass': ['top', 'organizationalUnit'], 'ou': branch,
            'aci': f'(targetattr="*")(version 3.0; acl "{branch}"; '
                   f'allow(read, search, compare, write, add, delete, moddn) userdn="ldap:///{account}";)',
        })
    with open(READY, 'w', encoding='utf-8'):
        pass


server = os.getppid()  # entrypoint.sh, replaced by dscontainer
print('Preparing 389DS', flush=True)
main()
os.kill(server, signal.SIGTERM)
