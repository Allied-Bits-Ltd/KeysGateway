# The builder for the KeysGateway .deb and .rpm (setup/Linux/make-packages-linux.ps1 -LinuxBuild container).
# It only packs prebuilt files, so one image (of the Docker host's architecture) makes the packages of every
# architecture. The packages are made and checked by an unprivileged user.
# The base image is pinned by digest (the multi-architecture index of ubuntu:24.04 on 2026-12-13); Dependabot proposes
# updates. Whatever the builder returns is still checked against the stage before signing (make-packages-linux.ps1).
FROM ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        dpkg-dev rpm lintian systemd shellcheck gnupg cpio xz-utils file \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --uid 10001 builder
USER builder
WORKDIR /home/builder
