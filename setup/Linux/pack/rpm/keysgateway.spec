# KeysGateway RPM. Built by pack.sh from a prepared file tree, without compiling:
#   rpmbuild -bb --target <x86_64|aarch64> --define "kg_version <version>" --define "kg_root <tree>"
#       --define "kg_guide_url <online guide>" keysgateway.spec
# The binaries are self-contained .NET: no automatic dependencies, no stripping, no debuginfo.
%global debug_package %{nil}
%global __os_install_post %{nil}
%global __strip /bin/true
%global _build_id_links none
%global _binary_payload w6.xzdio

Name:           keysgateway
Version:        %{kg_version}
Release:        1
Summary:        Key-management gateway with a KMIP server and a Vault API
License:        LicenseRef-KeysGateway
URL:            https://github.com/Allied-Bits-Ltd/KeysGateway
Vendor:         Allied Bits Ltd.
Packager:       Allied Bits Ltd. <info@alliedbits.com>
AutoReqProv:    no
Requires:       glibc, libgcc, libstdc++, openssl-libs, zlib
# The user and group are created with groupadd/useradd.
Requires(pre):  shadow-utils

%description
KeysGateway gives databases and applications a KMIP server and a
HashiCorp-Vault-compatible KV v2 API, and keeps the keys in cloud
key-management services (AWS KMS and Secrets Manager, Azure Key Vault)
or in local SQLite stores.

The package installs the self-contained server to /opt/keysgateway, the
systemd unit keysgateway.service (enabled, not started) and the command
keysgateway. Create the configuration in /etc/keysgateway (keysgateway
config init) before starting the service.

The user guide is installed to /usr/share/doc/keysgateway/guide and is
online at
%{kg_guide_url}

%prep

%build

%install
cp -a %{kg_root}/. %{buildroot}/

%pre
# Creates the system group and user keysgateway (kept on removal: files may still belong to them). A failure fails
# the installation.
set -e
if ! getent group keysgateway >/dev/null; then
    groupadd --system keysgateway
fi
if ! getent passwd keysgateway >/dev/null; then
    useradd --system --gid keysgateway --home-dir /var/lib/keysgateway --no-create-home \
        --shell /usr/sbin/nologin --comment "KeysGateway service" keysgateway
fi

%post
# Creates the directories, reloads systemd and enables the service on the first installation (without starting it:
# there is no configuration yet). On a first installation existing directories get their owner and mode; a symbolic
# link is refused. A failure to create a directory fails the installation; systemctl problems only warn.
set -e
first=no
if [ "$1" -eq 1 ]; then
    first=yes
fi
setup_dir() {
    if [ -L "$1" ]; then
        echo "keysgateway: $1 is a symbolic link; refusing to use it" >&2
        exit 1
    fi
    if [ ! -d "$1" ]; then
        install -d -o "$2" -g "$3" -m "$4" "$1"
    elif [ "$5" = yes ]; then
        chown "$2:$3" "$1"
        chmod "$4" "$1"
    fi
}
setup_dir /etc/keysgateway root keysgateway 0750 "$first"
setup_dir /etc/keysgateway/secrets root root 0700 "$first"
setup_dir /etc/keysgateway/certs root keysgateway 0750 "$first"
setup_dir /var/lib/keysgateway keysgateway keysgateway 0700 "$first"
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload || true
fi
if [ "$first" = yes ]; then
    if command -v systemctl >/dev/null 2>&1; then
        systemctl enable keysgateway.service || echo "keysgateway: warning: could not enable keysgateway.service" >&2
    fi
    echo "KeysGateway is installed; keysgateway.service is enabled but not started."
    echo "The recommended way to configure it is install.sh from the installer bundle (see the installation guide,"
    echo "/usr/share/doc/keysgateway/guide/installation.md)."
    echo "To configure it by hand, create the token pepper and the configuration, then start the service:"
    echo "  keysgateway pepper create --out /etc/keysgateway/secrets/token-pepper"
    echo "  keysgateway config init --out /etc/keysgateway/appsettings.json ...   (options: keysgateway config help)"
    echo "  keysgateway config validate"
    echo "  systemctl start keysgateway"
fi

%preun
# Stops and disables the service when the package is erased (not on an upgrade).
if [ "$1" -eq 0 ]; then
    if [ -d /run/systemd/system ]; then
        systemctl stop keysgateway.service || true
    fi
    if command -v systemctl >/dev/null 2>&1; then
        systemctl disable keysgateway.service || true
    fi
fi
exit 0

%postun
# Reloads systemd. On an upgrade the service is restarted only if it is running (a stopped or disabled service stays
# as it is). Nothing under /etc/keysgateway or /var/lib/keysgateway is deleted; erasing says where they are.
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload || true
fi
if [ "$1" -ge 1 ]; then
    if [ -d /run/systemd/system ]; then
        systemctl try-restart keysgateway.service \
            || echo "keysgateway: warning: the service did not restart; see: systemctl status keysgateway" >&2
    fi
else
    dropin=/etc/systemd/system/keysgateway.service.d/data-dir.conf
    echo "KeysGateway was removed. These were kept; delete them yourself when they are no longer needed:"
    echo "  configuration, certificates, token pepper and license key (license.key): /etc/keysgateway"
    echo "  data: /var/lib/keysgateway"
    if [ -f "$dropin" ]; then
        sed -n 's/^ReadWritePaths=\(.*\)$/  data (custom directory): \1/p' "$dropin"
        echo "  data-directory drop-in: $dropin"
    fi
    echo "  the system user and group keysgateway"
fi
exit 0

%files
%defattr(-,root,root,-)
/opt/keysgateway
/usr/bin/keysgateway
/usr/lib/systemd/system/keysgateway.service
/usr/share/doc/keysgateway
/usr/share/keysgateway
# The icon files only: the hicolor directories belong to the icon theme.
/usr/share/icons/hicolor/*/apps/keysgateway.png
/usr/share/icons/hicolor/scalable/apps/keysgateway.svg
