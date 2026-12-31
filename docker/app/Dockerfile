# A single binary, run on different systems and JVMs according to RUNTIME (diversity).
ARG RUNTIME=eclipse-temurin:21-jre-alpine

FROM maven:3.9-eclipse-temurin-21 AS build
WORKDIR /src
COPY . .
RUN mvn -q -B package -Dmaven.test.skip=true

FROM ${RUNTIME}
COPY --from=build /src/fit-ldap/target/lib /app/lib
COPY --from=build /src/fit-ldap/target/fit-ldap.jar /app/
COPY docker/app/fit-ldap /usr/local/bin/fit-ldap
RUN chmod 755 /usr/local/bin/fit-ldap
USER 1000:1000
HEALTHCHECK --interval=10s --timeout=5s --start-period=300s --retries=3 \
    CMD wget -q -O /dev/null http://127.0.0.1:8080/status 2>/dev/null \
        || bash -c '</dev/tcp/127.0.0.1/8080' 2>/dev/null || nc -z 127.0.0.1 8080
ENTRYPOINT ["fit-ldap"]
