# Every image of the system. "app" runs gateways, console and tools; "node-*" are the nodes, each an operating
# system holding a BFT replica and an LDAP server. Diversity: every node has its own system and LDAP vendor.
ARG RUNTIME=eclipse-temurin:21-jre-alpine-3.22

FROM maven:3.9-eclipse-temurin-21 AS build
WORKDIR /src
COPY pom.xml ./
COPY bft-smart bft-smart
COPY fit-ldap fit-ldap
RUN mvn -q -B package -Dmaven.test.skip=true && mkdir /app \
    && cp -r fit-ldap/target/lib fit-ldap/target/fit-ldap.jar /app/
COPY docker/node/fit-ldap docker/node/fit-node /app/
RUN chmod 755 /app/fit-ldap /app/fit-node

FROM ${RUNTIME} AS app
COPY --from=build /app /app
USER 1000:1000
HEALTHCHECK --interval=10s --timeout=5s --start-period=300s --retries=3 \
    CMD wget -q -O /dev/null http://127.0.0.1:8080/status 2>/dev/null \
        || bash -c '</dev/tcp/127.0.0.1/8080' 2>/dev/null || nc -z 127.0.0.1 8080
ENTRYPOINT ["/app/fit-ldap"]

# ---------------------------------------------------------------- nodes
# User 10389 runs the LDAP server; the replica runs as the owner of the keys. See docker/node/fit-node.

FROM eclipse-temurin:21-jre-alpine-3.22 AS node-openldap
RUN apk add --no-cache setpriv openldap openldap-clients openldap-back-mdb openldap-passwd-sha2 \
    && echo 'ldapnode:x:10389:10389::/data:/bin/sh' >> /etc/passwd && echo 'ldapnode:x:10389:' >> /etc/group \
    && mkdir /data && chown 10389:10389 /data
COPY --from=build /app /app
COPY docker/ldap/openldap /ldap
VOLUME /data
HEALTHCHECK --interval=10s --timeout=8s --start-period=600s --retries=6 CMD ["/app/fit-node", "health"]
ENTRYPOINT ["/app/fit-node"]

FROM alpine:3.22 AS fetch-opendj
ARG VERSION=5.2.1
ARG SHA256=dd0dec596b2c842661299de196060ec6c601c3ff15d8b49c781b87bf637dbe25
ADD https://github.com/OpenIdentityPlatform/OpenDJ/releases/download/${VERSION}/opendj-${VERSION}.zip /opendj.zip
RUN echo "$SHA256  /opendj.zip" | sha256sum -c && unzip -q /opendj.zip -d /opt && chmod -R a+rX /opt/opendj

FROM ibm-semeru-runtimes:open-21-jre-noble AS openj9

# OpenDJ runs on HotSpot and the replica on OpenJ9
FROM eclipse-temurin:21-jre-noble AS node-opendj
RUN echo 'ldapnode:x:10389:10389::/data:/bin/sh' >> /etc/passwd && echo 'ldapnode:x:10389:' >> /etc/group \
    && mkdir /data && chown 10389:10389 /data
COPY --from=openj9 /opt/java/openjdk /opt/java/openj9
ENV APP_JAVA=/opt/java/openj9/bin/java
COPY --from=fetch-opendj /opt/opendj /opt/opendj
COPY --from=build /app /app
COPY docker/ldap/opendj /ldap
VOLUME /data
HEALTHCHECK --interval=10s --timeout=8s --start-period=600s --retries=6 CMD ["/app/fit-node", "health"]
ENTRYPOINT ["/app/fit-node"]

FROM alpine:3.22 AS fetch-apacheds
ARG VERSION=2.0.0.AM27
ARG SHA256=489f415fa9600c79fc506644374e0d51b2734846153e53ae20a8337083cb9e73
ADD https://archive.apache.org/dist/directory/apacheds/dist/${VERSION}/apacheds-${VERSION}.tar.gz /apacheds.tar.gz
RUN echo "$SHA256  /apacheds.tar.gz" | sha256sum -c \
    && mkdir /opt/apacheds && tar xzf /apacheds.tar.gz -C /opt/apacheds --strip-components=1 \
    && chmod -R a+rX /opt/apacheds

FROM amazoncorretto:21-al2023-headless AS node-apacheds
RUN dnf install -y openldap-clients findutils gawk util-linux && dnf clean all \
    && echo 'ldapnode:x:10389:10389::/data:/bin/sh' >> /etc/passwd && echo 'ldapnode:x:10389:' >> /etc/group \
    && mkdir /data && chown 10389:10389 /data
COPY --from=fetch-apacheds /opt/apacheds /opt/apacheds
COPY --from=build /app /app
COPY docker/ldap/apacheds /ldap
VOLUME /data
HEALTHCHECK --interval=10s --timeout=8s --start-period=600s --retries=6 CMD ["/app/fit-node", "health"]
ENTRYPOINT ["/app/fit-node"]

# dscontainer needs its user to have a name. Copying ns-slapd drops its file capability, which would keep it from
# starting without privileges (it listens on 3389, so it needs none).
FROM 389ds/dirsrv:3.1 AS node-389ds
USER root
RUN echo 'ldapnode:x:10389:10389::/data:/bin/sh' >> /etc/passwd && echo 'ldapnode:x:10389:' >> /etc/group \
    && mkdir -p /data && chown -R 10389:10389 /data /etc/dirsrv \
    && cp /usr/sbin/ns-slapd /tmp/ns-slapd && mv /tmp/ns-slapd /usr/sbin/ns-slapd && chmod 755 /usr/sbin/ns-slapd
COPY --from=eclipse-temurin:21-jre-noble /opt/java/openjdk /opt/java/openjdk
ENV APP_JAVA=/opt/java/openjdk/bin/java
COPY --from=build /app /app
COPY docker/ldap/389ds /ldap
VOLUME /data
HEALTHCHECK --interval=10s --timeout=8s --start-period=600s --retries=6 CMD ["/app/fit-node", "health"]
ENTRYPOINT ["/app/fit-node"]
CMD []
