# Test image: Percona Distribution for PostgreSQL 18.7 with pg_tde 2.3.0 built from the tagged source.
# Test tool only. Percona publishes no pg_tde 2.3.0 package yet (2026-11-30), so the extension is compiled in a builder
# stage; the final image is the unchanged Percona image plus the built pg_tde files (extension, library, CLI tools).
# Build it with build-image.sh, which prepares the context from a local pg_tde clone (git archive of tag 2.3.0).

ARG BASE=percona/percona-distribution-postgresql:18.7

FROM ${BASE} AS build
USER root
# Toolchain from Red Hat UBI 9 (gcc / g++ are already in the image).
# zlib / lz4 / zstd headers: the server was built with them, and pg_tde's CLI tools (pg_tde_basebackup and others) need them.
RUN microdnf install -y --setopt=tsflags=nodocs --setopt=install_weak_deps=0 cmake meson ninja-build openssl-devel \
      zlib-devel lz4-devel libzstd-devel \
 && microdnf clean all
# Headers and static front-end libraries (libpgfeutils, for the pg_tde CLI tools) from Percona's repository. The
# exact rebuilds of the image's packages (server 18.7.1-4.2, libcurl 8.23.0-3.4) are not published, so neighbouring rebuilds of the same upstream versions are unpacked without the
# release-match dependency check. Their signatures are verified against Percona's packaging key first.
ARG PERCONA_REPO=https://repo.percona.com/ppg-18/yum/release/9/RPMS/x86_64
RUN cd /tmp \
 && curl -fsSLO https://repo.percona.com/yum/PERCONA-PACKAGING-KEY \
 && rpm --import PERCONA-PACKAGING-KEY \
 && curl -fsSLO ${PERCONA_REPO}/percona-postgresql18-devel-18.7.1-4.1.el9.x86_64.rpm \
 && curl -fsSLO ${PERCONA_REPO}/percona-postgresql18-static-18.7.1-4.1.el9.x86_64.rpm \
 && curl -fsSLO ${PERCONA_REPO}/libcurl-devel-8.23.0-3.8.el9.x86_64.rpm \
 && rpm -K /tmp/*.rpm \
 && rpm -i --nodeps --excludedocs /tmp/*.rpm \
 && rm -f /tmp/*.rpm \
 && sed -i '/^Requires.private:/d' /usr/lib64/pkgconfig/libcurl.pc
# (libcurl.pc lists static-link-only dependencies whose .pc files are not installed; pg_tde links libcurl dynamically.)
# Percona's static libraries carry GCC 14 LTO bytecode next to machine code (fat LTO objects); the image has GCC 11,
# so link without LTO and use the machine code.
COPY pg_tde/ /src/pg_tde/
RUN cd /src/pg_tde \
 && meson setup build --buildtype=release -Dpg_config=/usr/pgsql-18/bin/pg_config -Db_lto=false -Dc_link_args=-fno-lto -Dcpp_link_args=-fno-lto \
 && ninja -C build \
 && DESTDIR=/out ninja -C build install

FROM ${BASE}
USER root
COPY --from=build /out/ /
USER 26
LABEL org.opencontainers.image.description="KeysGateway test image: Percona PostgreSQL 18.7 with pg_tde 2.3.0 built from source"
