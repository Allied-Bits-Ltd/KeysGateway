# MariaDB with the hashicorp_key_management plugin.
#
# The official image does not contain the plugin. It is a separate package (about 19 KB) in the MariaDB package
# repository that the image is already configured with, at the same version as the server.
ARG MARIADB_IMAGE=mariadb:11.8
FROM ${MARIADB_IMAGE}
RUN apt-get update \
 && apt-get install -y --no-install-recommends mariadb-plugin-hashicorp-key-management \
 && rm -rf /var/lib/apt/lists/*
