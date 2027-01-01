# Every image of the system. OS chooses the operating system of any of them, and LDAP the directory server of a
# node; docker/pairs lists the combinations that exist.
#   app    gateways, console and tools
#   node   a BFT replica and an LDAP server in the same operating system
ARG OS=alpine
ARG LDAP=openldap

FROM maven:3.9-eclipse-temurin-21 AS build
WORKDIR /src
COPY pom.xml ./
COPY bft-smart bft-smart
COPY fit-ldap fit-ldap
RUN mvn -q -B package -Dmaven.test.skip=true && mkdir /app \
    && cp -r fit-ldap/target/lib fit-ldap/target/fit-ldap.jar /app/
COPY docker/node/fit-ldap docker/node/fit-node /app/
RUN chmod 755 /app/fit-ldap /app/fit-node

# ---------------------------------------------------------------- operating systems, each with a Java 21 runtime

FROM eclipse-temurin:21-jre-alpine-3.22 AS os-alpine

FROM ibm-semeru-runtimes:open-21-jre-noble AS openj9

# the Java LDAP servers run on HotSpot and the replica on OpenJ9
FROM eclipse-temurin:21-jre-noble AS os-ubuntu
COPY --from=openj9 /opt/java/openjdk /opt/java/openj9
ENV APP_JAVA=/opt/java/openj9/bin/java

FROM debian:13-slim AS os-debian
RUN apt-get update && apt-get install -y --no-install-recommends openjdk-21-jre-headless && rm -rf /var/lib/apt/lists/*

FROM rockylinux/rockylinux:9 AS os-rocky
RUN dnf install -y --setopt=install_weak_deps=False java-21-openjdk-headless && dnf clean all

FROM amazoncorretto:21-al2023-headless AS os-amazon

FROM opensuse/tumbleweed AS os-opensuse
RUN zypper -n install --no-recommends java-21-openjdk-headless && zypper clean -a

FROM os-${OS} AS app
COPY --from=build /app /app
USER 1000:1000
HEALTHCHECK --interval=10s --timeout=5s --start-period=300s --retries=3 \
    CMD wget -q -O /dev/null http://127.0.0.1:8080/status 2>/dev/null \
        || bash -c '</dev/tcp/127.0.0.1/8080' 2>/dev/null || nc -z 127.0.0.1 8080
ENTRYPOINT ["/app/fit-ldap"]

# ---------------------------------------------------------------- LDAP servers
# User 10389 runs the LDAP server; the replica runs as the owner of the keys. See docker/node/fit-node.

FROM alpine:3.22 AS fetch-opendj
ARG VERSION=5.2.1
ARG SHA256=dd0dec596b2c842661299de196060ec6c601c3ff15d8b49c781b87bf637dbe25
ADD https://github.com/OpenIdentityPlatform/OpenDJ/releases/download/${VERSION}/opendj-${VERSION}.zip /opendj.zip
RUN echo "$SHA256  /opendj.zip" | sha256sum -c && unzip -q /opendj.zip -d /opt && chmod -R a+rX /opt/opendj

FROM alpine:3.22 AS fetch-apacheds
ARG VERSION=2.0.0.AM27
ARG SHA256=489f415fa9600c79fc506644374e0d51b2734846153e53ae20a8337083cb9e73
ADD https://archive.apache.org/dist/directory/apacheds/dist/${VERSION}/apacheds-${VERSION}.tar.gz /apacheds.tar.gz
RUN echo "$SHA256  /apacheds.tar.gz" | sha256sum -c \
    && mkdir /opt/apacheds && tar xzf /apacheds.tar.gz -C /opt/apacheds --strip-components=1 \
    && chmod -R a+rX /opt/apacheds

FROM os-${OS} AS node-base
COPY docker/node/install /install
RUN echo 'ldapnode:x:10389:10389::/data:/bin/sh' >> /etc/passwd && echo 'ldapnode:x:10389:' >> /etc/group \
    && mkdir /data && chown 10389:10389 /data

FROM node-base AS node-openldap
RUN sh /install openldap

FROM node-base AS node-opendj
RUN sh /install opendj
COPY --from=fetch-opendj /opt/opendj /opt/opendj

FROM node-base AS node-apacheds
RUN sh /install apacheds
COPY --from=fetch-apacheds /opt/apacheds /opt/apacheds

FROM node-base AS node-389ds
RUN sh /install 389ds

FROM node-${LDAP} AS node
ARG LDAP
COPY docker/ldap/${LDAP} /ldap
COPY --from=build /app /app
VOLUME /data
HEALTHCHECK --interval=10s --timeout=8s --start-period=600s --retries=6 CMD ["/app/fit-node", "health"]
ENTRYPOINT ["/app/fit-node"]
