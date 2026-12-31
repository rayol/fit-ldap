FROM 389ds/dirsrv:3.1
# dscontainer needs its user to have a name. Copying ns-slapd drops its file capability, which would
# keep it from starting in a container without capabilities (it listens on 3389, so it needs none).
ARG FIT_UID=1000
ARG FIT_GID=1000
USER root
RUN (cut -d: -f3 /etc/group | grep -qx "$FIT_GID" || echo "fit:x:$FIT_GID:" >> /etc/group) \
    && (cut -d: -f3 /etc/passwd | grep -qx "$FIT_UID" || echo "fit:x:$FIT_UID:$FIT_GID::/data:/bin/sh" >> /etc/passwd) \
    && chown -R "$FIT_UID:$FIT_GID" /data /etc/dirsrv \
    && cp /usr/sbin/ns-slapd /tmp/ns-slapd && mv /tmp/ns-slapd /usr/sbin/ns-slapd && chmod 755 /usr/sbin/ns-slapd
COPY entrypoint.sh prepare.py /
VOLUME /data
EXPOSE 3389
HEALTHCHECK --interval=10s --timeout=8s --start-period=300s --retries=6 \
    CMD test -e /data/ready && bash -c '</dev/tcp/127.0.0.1/3389'
ENTRYPOINT ["sh", "/entrypoint.sh"]
