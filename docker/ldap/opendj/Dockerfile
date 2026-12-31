FROM alpine:3.22 AS fetch
ARG VERSION=5.2.1
ARG SHA256=dd0dec596b2c842661299de196060ec6c601c3ff15d8b49c781b87bf637dbe25
ADD https://github.com/OpenIdentityPlatform/OpenDJ/releases/download/${VERSION}/opendj-${VERSION}.zip /opendj.zip
RUN echo "$SHA256  /opendj.zip" | sha256sum -c && unzip -q /opendj.zip -d /opt && chmod -R a+rX /opt/opendj

FROM eclipse-temurin:21-jre-noble
COPY --from=fetch /opt/opendj /opt/opendj
RUN mkdir -p /data && chmod 1777 /data
COPY entrypoint.sh /entrypoint.sh
VOLUME /data
EXPOSE 3389
HEALTHCHECK --interval=10s --timeout=5s --start-period=300s --retries=6 \
    CMD bash -c '</dev/tcp/127.0.0.1/3389'
ENTRYPOINT ["sh", "/entrypoint.sh"]
