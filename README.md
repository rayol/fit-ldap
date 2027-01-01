# FIT-LDAP

A fault- and intrusion-tolerant LDAP directory service. It implements the architecture of the paper
*FIT-LDAP: Um Serviço de Diretório Tolerante a Falhas e Intrusões* ("A Fault-Tolerant and Intrusion-Tolerant
Directory Service", in Portuguese), with Docker containers in place of the virtual machines.

To a client, it is an ordinary LDAP v3 server. Behind it, four nodes execute every operation in the same order.
As in the evaluation of the paper, each node is one operating system running a BFT replica and an LDAP server, and
each has a different system and a different LDAP vendor. A reply only goes out when at least three replicas agree:
one node can be compromised without any client receiving a false reply.

![Architecture](docs/architecture.png)

| Node | Operating system | LDAP server | JVM of the replica |
|---|---|---|---|
| `replica0` | Alpine | OpenLDAP | HotSpot |
| `replica1` | Ubuntu | OpenDJ | OpenJ9 |
| `replica2` | Amazon Linux | ApacheDS | Corretto |
| `replica3` | openSUSE | 389 Directory Server | HotSpot |

These are the defaults: the system and the LDAP server of each node can be chosen, as can the system of each gateway.

## The lab: everything from the browser

```sh
./fitctl lab           # prints an address such as http://127.0.0.1:8000/?token=...
```

Besides Docker, it needs Python 3.8 or later. The page has four tabs:

- **Environment**: choose the operating system and the directory service of each replica and the system of each
  gateway, then *Start*; the first start also generates the keys. Shows the state of each node, and causes and
  undoes faults. The presets include the two scenarios of the paper, with and without diversity.
- **Client**: populate the directory, and search, add, modify and delete entries.
- **Experiments**: throughput and latency of searches, additions, modifications and deletions, for several numbers of
  clients and message sizes; and the effect of a fault on a constant load, second by second.
- **Results**: figures like those of the paper, comparison of up to four experiments, and export as PNG, SVG and CSV.
  The experiments are kept in `experiments/`, each with the environment in which it ran.

Changing the system or the server of a replica **erases the directory**, after asking: servers filled at different
moments would disagree. The keys, the administrator password and the experiments stay. To compare scenarios, run the
same experiment in each and select both in *Results*.

Only the combinations that run on the packages of the system itself are offered ([docker/pairs](docker/pairs)):

| | OpenLDAP | OpenDJ | ApacheDS | 389 Directory Server |
|---|---|---|---|---|
| Alpine | yes | yes | yes | not packaged |
| Ubuntu | yes | yes | yes | yes |
| Debian | yes | yes | yes | yes |
| Rocky Linux | no SHA-512 module | yes | yes | yes |
| Amazon Linux | yes | yes | yes | not packaged |
| openSUSE | yes | yes | yes | yes |

The lab operates Docker, so whoever opens it controls the machine: it only listens on `127.0.0.1` and requires the
token in the address. To use it from another computer, open an SSH tunnel (`ssh -L 8000:127.0.0.1:8000 host`).

## Usage from the terminal

Requirements: Docker 23 or later with the Compose plugin, and about 4 GB of free memory.

```sh
./fitctl init          # generates the keys and .env; for remote access: ./fitctl init ldap.example.org,10.0.0.5
./fitctl up            # builds and starts everything; the first run downloads the images and takes a while
./fitctl password      # initial administrator password
./fitctl status
```

- **Web console**: <http://127.0.0.1:8080>, user `admin`. Manages people and groups, browses the directory,
  changes passwords and shows the state of the replicas.
- **LDAP**: gateway 1 on ports 389 and 636 (LDAPS); gateway 2 on ports 1389 and 1636. Both accept StartTLS.
  The certificate of the authority is in `deploy/public/ca.crt`.

```sh
LDAPTLS_CACERT=deploy/public/ca.crt ldapsearch -x -H ldaps://localhost \
    -D uid=admin,ou=people,dc=fit,dc=example -W -b dc=fit,dc=example '(uid=admin)'
```

Configure both gateways in the clients (`URI ldaps://a ldaps://b:1636`): if one goes down, the client uses the
other. Members of the group `cn=admins,ou=groups,BASE_DN` manage everything; everyone else reads the directory
and changes only their own password and phone numbers.

`ldap0` to `ldap3` name the LDAP servers inside the nodes. The options, such as suffix, ports, systems, vendors, mandatory TLS and anonymous reads, are in `.env`, with comments.
`BASE_DN` can only be chosen before `init`: copy `.env.example` to `.env`, edit it and run `init`.

## Seeing intrusion tolerance at work

Keep the console open at *Replicas* and, in another terminal:

| Command | What happens |
|---|---|
| `./fitctl attack 2 lie` | replica 2 accepts any password and forges search results; clients still receive the right result |
| `./fitctl attack 2 delay` | replica 2 starts replying late |
| `./fitctl tamper 1` | an intruder changes the administrator straight in the OpenDJ server; the next audit of replica 1 notices and repairs it |
| `./fitctl kill ldap0` | only the LDAP server of node 0 dies; replica 0 uses the alternative one, in node 1 |
| `./fitctl kill replica3` | the whole node 3 goes down, with its LDAP server; the service carries on with three |
| `./fitctl kill gateway1` | clients configured with both gateways carry on through the second |

`./fitctl heal NAME` undoes each of them (`replica2`, `ldap0`, `gateway1`...). Do one at a time: the system
tolerates **one** faulty replica, and two at once stop the service.

`./fitctl rejuvenate` performs proactive recovery: one node at a time, it deletes the container and its data,
recreates it from the image and waits for the state to come back from the other replicas before moving on. Schedule
it in cron to limit how long an undetected intruder can stay. The keys of the node do not change; if they may have
leaked, reinstall.

## Performance evaluation

`./fitctl bench` repeats the experiment of section 3.1: 10, 25, 50 and 100 clients, 1000 searches each, entries
of 1 to 512 bytes, five runs. The result comes out as CSV. `BENCH_TYPES` adds other operations to the searches. The
test logs in as the administrator, with the password in `deploy/admin-password.txt`; if you changed it in the console,
update the file.

```sh
BENCH_TYPES=search,add,modify,delete BENCH_ENTRIES=45000 ./fitctl bench > result.csv
```

The evaluation begins with a short warm-up. Failed operations are not counted in the throughput, but appear in the last
column. The gateway refuses more than `MAX_REQUESTS_PER_IP` requests per second from one address: raise it in `.env`
if a fast machine gets there.

The paper compares scenarios with and without diversity. Choose them in the lab, or in `OS0` to `OS3` and `LDAP0` to
`LDAP3`, in `.env`, and run `./fitctl reset` and `./fitctl up`. Each combination has its own data volume. To change an
installation without losing what it holds, do not use `reset`: replace one node at a time and wait until
`./fitctl status` shows every replica intact, as a new server starts empty and is filled in by the other replicas.

The numbers depend on the machine and are not comparable to the ~1400 op/s of the paper, measured in another
environment.

## From the paper to the code

| Paper | Implementation |
|---|---|
| Gateway: LDAP server to the client, BFT proxy to the replicas | [GatewayServer](fit-ldap/src/main/java/br/edu/ufam/fitldap/gateway/GatewayServer.java) |
| Gateway as a defence barrier | [Firewall](fit-ldap/src/main/java/br/edu/ufam/fitldap/gateway/Firewall.java): per-IP limits on connections, requests and wrong passwords |
| Waiting for 2f+1 identical replies, with retransmission | [BftClient](fit-ldap/src/main/java/br/edu/ufam/fitldap/bft/BftClient.java) |
| Deterministic, ordered SMR replica | [ReplicaServer](fit-ldap/src/main/java/br/edu/ufam/fitldap/replica/ReplicaServer.java) and [DirectoryStateMachine](fit-ldap/src/main/java/br/edu/ufam/fitldap/replica/DirectoryStateMachine.java) |
| Default path and alternative path | [DirectoryStore](fit-ldap/src/main/java/br/edu/ufam/fitldap/replica/DirectoryStore.java) |
| One replica and one LDAP server per system | [fit-node](docker/node/fit-node), which runs both in the same container |
| LDAP server diversity | [docker/ldap](docker/ldap) and [Canonical](fit-ldap/src/main/java/br/edu/ufam/fitldap/replica/Canonical.java) |
| Operating system diversity | one system per node, in the [Dockerfile](docker/Dockerfile), and [docker/pairs](docker/pairs) |
| Reactive recovery | periodic audit in `ReplicaServer` |
| Proactive recovery | `./fitctl rejuvenate` |
| Evaluation client | [Benchmark](fit-ldap/src/main/java/br/edu/ufam/fitldap/tools/Benchmark.java), and the [lab](lab/lab.py) for the figures |

The paper leaves some points open, which were settled as follows:

- **Different vendors reply differently.** They vary in attribute order, letter case in DNs, error codes and
  schema. So the LDAP server only stores: schema, permissions, inequality filters, password hashing and reply
  format are decided in the replica, identically in all of them.
- **Alternative servers are shared in pairs.** Replicas 0 and 1 use each other's server as the alternative, and
  so do 2 and 3. Each replica has its own branch in each server (`ou=rN,o=fit`), inaccessible to the other.
- **Isolation inside the node.** The replica and the LDAP server share the system, but run as different users: the
  LDAP server cannot read the keys of the replica. The LDAP port only answers in the node itself and in its pair.
- **Audit.** Every `AUDIT_SECONDS`, each replica compares the digest of its state with the one voted by the
  others. If they differ, it installs the state confirmed by 2f+1 replicas.

### Changes to BFT-SMaRt

[bft-smart](bft-smart) contains the main code of BFT-SMaRt 2.0 (Apache 2.0 licence), without demos and tests,
with these changes:

- Mutual TLS between all nodes, with one certificate per node, pinned by the others; the announced identifier
  must match the certificate. The original uses one key common to all.
- Request signatures are always verified, including when requests arrive through the leader.
- `ServerViewController.getReplicasWithout` modified a shared internal list, which intermittently blocked the
  return of a recovered replica.
- A recreated replica no longer takes itself for up to date after a failed state transfer. The original could then
  return without the state, the log or the current leader, and stop the service at the next fault. The transfer is
  also retried at once when the replies disagree, and its timeout no longer grows until it overflows.
- The empty batch that a new leader decides when it has no pending requests is logged like any other decision. The
  original failed on it and left a gap in the state log of every replica, after which none could be recovered until
  the next checkpoint. Empty batches proposed outside a leader change are refused.
- A recovered replica drops the requests that the others had already executed, instead of waiting for them forever
  and asking for one leader change after another.
- A recovering replica accepts a decision proven by 2f+1 signatures even if its requests look old to it. Otherwise, one
  that came back under load could wait for that decision forever.
- The name of each replica is resolved again at each connection, because a recreated container may change IP. This is
  done outside the threads that carry the traffic, and the key store is read only once: with a replica down, each
  attempt to reconnect to it used to hold the gateway for seconds.
- Faster reconnection, without leaking a lock and without an exception when the channel does not exist yet;
  fewer threads per client.

## Security and limits

- **f = 1.** The service tolerates one malicious node: a compromised LDAP server counts as a fault of the replica
  that uses it. As servers are shared in pairs, compromising one of them may affect both replicas of the pair while
  the second is on its alternative path.
- **One system per node.** Whoever breaks into the LDAP server and then gains root in the container also controls the
  replica. Separate users make this harder, not impossible.
- **Shared kernel.** Containers differ in system, libraries and programs, but all use the kernel of the host. For
  different kernels, distribute the nodes over virtual or physical machines.
- **A compromised gateway** sees the passwords that go through it and can reply whatever it likes to the clients
  connected to it. As in the paper, the client is ordinary LDAP and does not check the votes. The gateway cannot
  forge the agreement between replicas or impersonate another gateway.
- **Everything on one machine** protects against compromised processes and software defects, not against the
  host going down or being compromised. `compose.yaml` is single-host; to distribute the system, run the same
  images on different machines, with `REPLICAS` pointing to the address of each.
- **A simultaneous crash** of all four replicas during a write may leave them with different states. If no three
  are equal, the audit shows "no quorum" and does not pick a side by itself. `./fitctl down` avoids this by
  stopping the gateways first.
- `deploy/` holds the keys of every node. `deploy/ca` and `deploy/admin-password.txt` are not used in operation:
  move them off the host after installing (`bench` needs the password).
- Port 389 accepts unencrypted passwords for compatibility. On an untrusted network, use `REQUIRE_TLS=true`.
- The console uses HTTP and therefore only listens on `127.0.0.1`. To expose it, put an HTTPS proxy in front.
- Only the classes `domain`, `country`, `locality`, `organization`, `organizationalUnit`, `organizationalRole`,
  `person`, `organizationalPerson`, `inetOrgPerson`, `groupOfNames`, `groupOfUniqueNames`, `posixAccount` and
  `shadowAccount` are supported, as they mean the same to all four vendors. `posixGroup` does not, so it is left
  out. A search returns at most 100000 entries.

## Development

```sh
mvn verify             # Java 21; the tests start a whole installation in the JVM, with in-memory servers
```

`DiversityTest` only runs with real servers: it applies the same script to each vendor and demands byte-identical
replies and states. Run it when changing the version of an LDAP server:

```sh
FIT_VENDORS=openldap=127.0.0.1:20389/0/PASSWORD0,opendj=127.0.0.1:20391/1/PASSWORD1 mvn verify
```

Each item is `vendor=host:port/replica/password`; the same vendor may appear more than once, on different systems. The test deletes the branch of the replica.
