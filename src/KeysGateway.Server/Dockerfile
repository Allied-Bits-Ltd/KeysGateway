# KeysGateway server image.
#
# Build from the repository root (the build context must contain the solution-wide props and global.json), with the
# release date of the build: the UTC date of the HEAD commit, which the licence check compares with a key's limits
# (the build fails without it; the context holds no .git to read it from):
#   docker build -f src/KeysGateway.Server/Dockerfile \
#     --build-arg RELEASE_DATE=$(TZ=UTC git log -1 --format=%cd --date=format-local:%Y-%m-%d) -t keysgateway:1.0.0 .
#
# Runtime layout:
#   /app                         the server
#   /etc/keysgateway             the content root: appsettings.json (and appsettings.{Environment}.json) is read from
#                                here, so mount a configuration directory (with certificates) read-only at this path;
#                                KeysGateway__* environment variables and command-line options also apply
#   /var/lib/keysgateway         writable data directory for SQLite stores and backups (a volume), owned by the app user
#                                and closed to everyone else (0700); a new named volume takes this mode and owner
# Keep certificates and the configuration read-only. Pass secrets (token pepper, cloud credentials) as environment
# variables from your orchestrator's secret store, never in the image or the configuration.
#
# The image has no shell and runs as the non-root "app" user (UID 1654). Probe /health/live and /health/ready on the
# health endpoint from the orchestrator; Docker HEALTHCHECK is not available without a shell or curl.
# Admin commands run in the same image:  docker run --rm ... keysgateway:1.0.0 admin check

# The base images are pinned by digest (the multi-architecture indexes of the tags on 2026-12-13); Dependabot proposes
# updates of tag and digest together. Keep the SDK and the runtime on the same .NET major version.
FROM mcr.microsoft.com/dotnet/sdk:10.0-noble@sha256:75e4e163eab3277548a21815b44d3ac4aef3ecfd86150ab7543ba9074555dc2e AS build
WORKDIR /src
# Restore first, from the project files only, so the layer is reused while only code changes.
COPY global.json nuget.config Directory.Build.props Directory.Packages.props LICENSE.md ./
COPY src/KeysGateway.Abstractions/KeysGateway.Abstractions.csproj src/KeysGateway.Abstractions/packages.lock.json src/KeysGateway.Abstractions/
COPY src/KeysGateway.Core/KeysGateway.Core.csproj src/KeysGateway.Core/packages.lock.json src/KeysGateway.Core/
COPY src/KeysGateway.Kmip/KeysGateway.Kmip.csproj src/KeysGateway.Kmip/packages.lock.json src/KeysGateway.Kmip/
COPY src/KeysGateway.Vault/KeysGateway.Vault.csproj src/KeysGateway.Vault/packages.lock.json src/KeysGateway.Vault/
COPY src/KeysGateway.Storage.Sql/KeysGateway.Storage.Sql.csproj src/KeysGateway.Storage.Sql/packages.lock.json src/KeysGateway.Storage.Sql/
COPY src/KeysGateway.Storage.Sqlite/KeysGateway.Storage.Sqlite.csproj src/KeysGateway.Storage.Sqlite/packages.lock.json src/KeysGateway.Storage.Sqlite/
COPY src/KeysGateway.Backends.Aws/KeysGateway.Backends.Aws.csproj src/KeysGateway.Backends.Aws/packages.lock.json src/KeysGateway.Backends.Aws/
COPY src/KeysGateway.Backends.Azure/KeysGateway.Backends.Azure.csproj src/KeysGateway.Backends.Azure/packages.lock.json src/KeysGateway.Backends.Azure/
# The project imports ReleaseDate.targets, which must exist when the project is read for the restore.
COPY src/KeysGateway.Licensing/KeysGateway.Licensing.csproj src/KeysGateway.Licensing/packages.lock.json src/KeysGateway.Licensing/ReleaseDate.targets src/KeysGateway.Licensing/
COPY src/KeysGateway.Server/KeysGateway.Server.csproj src/KeysGateway.Server/packages.lock.json src/KeysGateway.Server/
# Locked: the packages and their content hashes must match the committed lock files.
RUN dotnet restore src/KeysGateway.Server/KeysGateway.Server.csproj --locked-mode
# The release date (yyyy-MM-dd) compiled into the licence check. Declared after the restore, so that a new date keeps
# the restore layer, and checked before the sources are copied, so that a build without it fails before compiling.
ARG RELEASE_DATE
RUN case "$RELEASE_DATE" in \
        [0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]) ;; \
        *) echo "RELEASE_DATE must be the release date as yyyy-MM-dd (got '$RELEASE_DATE'). Build with" \
                "--build-arg RELEASE_DATE=\$(TZ=UTC git log -1 --format=%cd --date=format-local:%Y-%m-%d)" >&2; exit 1 ;; \
    esac \
    && if [ "$(date -u -d "$RELEASE_DATE" +%Y-%m-%d 2> /dev/null)" != "$RELEASE_DATE" ]; then \
        echo "RELEASE_DATE '$RELEASE_DATE' is not a valid date; give a real calendar date as yyyy-MM-dd." >&2; exit 1; \
    fi
COPY src/ src/
# The server project embeds the application icon.
COPY assets/keysgateway.ico assets/
# Analyzers already run in development and CI; skipping them here keeps the image build fast.
RUN dotnet publish src/KeysGateway.Server/KeysGateway.Server.csproj -c Release --no-restore -o /app \
        -p:UseAppHost=false -p:RunAnalyzers=false -p:GenerateDocumentationFile=false \
        -p:KeysGatewayReleaseDate=${RELEASE_DATE} \
    && rm -f /app/appsettings.example.json \
    && mkdir -p /data/var/lib/keysgateway /data/etc/keysgateway \
    && chmod 0700 /data/var/lib/keysgateway

FROM mcr.microsoft.com/dotnet/aspnet:10.0-noble-chiseled@sha256:b0d2fb5222beaf8dd6501192a8cafbef42a04fcfcc72602ecd4c4e756aacc2fb AS final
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
# The data directory holds the databases and backups: the app user only (0700), as the packages create it.
COPY --from=build --chown=1654:1654 --chmod=0700 /data/var/lib/keysgateway /var/lib/keysgateway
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
