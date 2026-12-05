# The builder for the KeysGateway .deb and .rpm (setup/Linux/make-packages-linux.ps1 -LinuxBuild container).
# It only packs prebuilt files, so one image (of the Docker host's architecture) makes the packages of every
# architecture. The packages are made and checked by an unprivileged user.
FROM ubuntu:24.04
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        dpkg-dev rpm lintian systemd shellcheck gnupg cpio xz-utils file \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --uid 10001 builder
USER builder
WORKDIR /home/builder
