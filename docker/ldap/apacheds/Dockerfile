FROM alpine:3.22 AS fetch
ARG VERSION=2.0.0.AM27
ARG SHA256=489f415fa9600c79fc506644374e0d51b2734846153e53ae20a8337083cb9e73
ADD https://archive.apache.org/dist/directory/apacheds/dist/${VERSION}/apacheds-${VERSION}.tar.gz /apacheds.tar.gz
RUN echo "$SHA256  /apacheds.tar.gz" | sha256sum -c \
    && mkdir /opt/apacheds && tar xzf /apacheds.tar.gz -C /opt/apacheds --strip-components=1 \
    && chmod -R a+rX /opt/apacheds

FROM amazoncorretto:21-al2023-headless
RUN dnf install -y openldap-clients findutils gawk && dnf clean all
COPY --from=fetch /opt/apacheds /opt/apacheds
RUN mkdir -p /data && chmod 1777 /data
COPY entrypoint.sh /entrypoint.sh
VOLUME /data
EXPOSE 3389
HEALTHCHECK --interval=10s --timeout=5s --start-period=300s --retries=6 \
    CMD bash -c '</dev/tcp/127.0.0.1/3389'
ENTRYPOINT ["sh", "/entrypoint.sh"]
