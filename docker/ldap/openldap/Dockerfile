FROM alpine:3.22
RUN apk add --no-cache openldap openldap-clients openldap-back-mdb openldap-passwd-sha2 \
    && mkdir /data && chmod 1777 /data
COPY entrypoint.sh /entrypoint.sh
VOLUME /data
EXPOSE 3389
HEALTHCHECK --interval=10s --timeout=5s --start-period=300s --retries=6 \
    CMD nc -z 127.0.0.1 3389
ENTRYPOINT ["sh", "/entrypoint.sh"]
