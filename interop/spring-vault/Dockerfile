# Spring Vault interoperability tool (test tool only). Pinned: Maven 3.9.11 on Eclipse Temurin 21.
FROM maven:3.9.11-eclipse-temurin-21@sha256:6fdc855a6ed81d288ca7ca37ac6ff5e9308b612485c0801d70b25a858c83d237
WORKDIR /app
COPY pom.xml .
RUN mvn -B -q dependency:go-offline
COPY src src
RUN mvn -B -q -o package dependency:copy-dependencies -DincludeScope=runtime
USER 65534:65534
ENTRYPOINT ["java", "-cp", "target/classes:target/dependency/*", "keysgateway.interop.SpringVaultInterop"]
