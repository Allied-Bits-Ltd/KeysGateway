# KeysGateway server image.
#
# Build from the repository root (the build context must contain the solution-wide props and global.json):
#   docker build -f src/KeysGateway.Server/Dockerfile -t keysgateway:1.0.0 .
#
# Runtime layout:
#   /app                         the server
#   /etc/keysgateway             the content root: appsettings.json (and appsettings.{Environment}.json) is read from
#                                here, so mount a configuration directory (with certificates) read-only at this path;
#                                KeysGateway__* environment variables and command-line options also apply
#   /var/lib/keysgateway         writable data directory for SQLite stores and backups (a volume)
# Keep certificates and the configuration read-only. Pass secrets (token pepper, cloud credentials) as environment
# variables from your orchestrator's secret store, never in the image or the configuration.
#
# The image has no shell and runs as the non-root "app" user (UID 1654). Probe /health/live and /health/ready on the
# health endpoint from the orchestrator; Docker HEALTHCHECK is not available without a shell or curl.
# Admin commands run in the same image:  docker run --rm ... keysgateway:1.0.0 admin check

ARG DOTNET_VERSION=10.0

FROM mcr.microsoft.com/dotnet/sdk:${DOTNET_VERSION}-noble AS build
WORKDIR /src
# Restore first, from the project files only, so the layer is reused while only code changes.
COPY global.json Directory.Build.props Directory.Packages.props LICENSE.md ./
COPY src/KeysGateway.Abstractions/KeysGateway.Abstractions.csproj src/KeysGateway.Abstractions/
COPY src/KeysGateway.Core/KeysGateway.Core.csproj src/KeysGateway.Core/
COPY src/KeysGateway.Kmip/KeysGateway.Kmip.csproj src/KeysGateway.Kmip/
COPY src/KeysGateway.Vault/KeysGateway.Vault.csproj src/KeysGateway.Vault/
COPY src/KeysGateway.Storage.Sql/KeysGateway.Storage.Sql.csproj src/KeysGateway.Storage.Sql/
COPY src/KeysGateway.Storage.Sqlite/KeysGateway.Storage.Sqlite.csproj src/KeysGateway.Storage.Sqlite/
COPY src/KeysGateway.Backends.Aws/KeysGateway.Backends.Aws.csproj src/KeysGateway.Backends.Aws/
COPY src/KeysGateway.Backends.Azure/KeysGateway.Backends.Azure.csproj src/KeysGateway.Backends.Azure/
COPY src/KeysGateway.Server/KeysGateway.Server.csproj src/KeysGateway.Server/
RUN dotnet restore src/KeysGateway.Server/KeysGateway.Server.csproj
COPY src/ src/
# Analyzers already run in development and CI; skipping them here keeps the image build fast.
RUN dotnet publish src/KeysGateway.Server/KeysGateway.Server.csproj -c Release --no-restore -o /app \
        -p:UseAppHost=false -p:RunAnalyzers=false -p:GenerateDocumentationFile=false \
    && rm -f /app/appsettings.example.json \
    && mkdir -p /data/var/lib/keysgateway /data/etc/keysgateway

FROM mcr.microsoft.com/dotnet/aspnet:${DOTNET_VERSION}-noble-chiseled AS final
# Set by the release workflow; the defaults describe a local build.
ARG VERSION=1.0.0
ARG REVISION=unknown
LABEL org.opencontainers.image.title="KeysGateway" \
      org.opencontainers.image.description="KMIP server and Vault-compatible KV v2 API in front of AWS KMS / Secrets Manager and Azure Key Vault" \
      org.opencontainers.image.vendor="Allied Bits Ltd." \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.source="https://github.com/Allied-Bits-Ltd/KeysGateway" \
      org.opencontainers.image.licenses="LicenseRef-PolyForm-Noncommercial-1.0.0 OR LicenseRef-PolyForm-Free-Trial-1.0.0 OR LicenseRef-Commercial"
WORKDIR /app
COPY --from=build /app ./
COPY LICENSE.md THIRD-PARTY-NOTICES.md ./
COPY --from=build --chown=1654:1654 /data/var/lib/keysgateway /var/lib/keysgateway
COPY --from=build /data/etc/keysgateway /etc/keysgateway
# The gateway binds its own endpoints (Kmip:Address/Port, Vault:Url, Health:Url); the base image's default HTTP port
# would only produce an "overriding addresses" warning.
# ASPNETCORE_CONTENTROOT is read by the server, DOTNET_CONTENTROOT by the admin commands.
ENV ASPNETCORE_HTTP_PORTS="" \
    ASPNETCORE_CONTENTROOT=/etc/keysgateway \
    DOTNET_CONTENTROOT=/etc/keysgateway
VOLUME ["/var/lib/keysgateway"]
EXPOSE 5696 8200 8201
USER app
ENTRYPOINT ["dotnet", "/app/KeysGateway.Server.dll"]
