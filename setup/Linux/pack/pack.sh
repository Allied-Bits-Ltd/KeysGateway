#!/bin/bash
# Makes the KeysGateway .deb and .rpm of one architecture from a build stage. Needs dpkg-deb and rpmbuild, not root.
#   pack.sh <stage dir> <version> <x64|arm64> <out dir> <messages dir>
# <messages dir> holds the installer messages (<lang>.msg). The packages are written to <out dir>:
#   keysgateway_<version>-1_<amd64|arm64>.deb and keysgateway-<version>-1.<x86_64|aarch64>.rpm
# A version suffix (1.2.0-rc.1) becomes a tilde (1.2.0~rc.1), so that a pre-release sorts before the release.
set -eu

if [ $# -ne 5 ]; then
    echo "usage: pack.sh <stage dir> <version> <x64|arm64> <out dir> <messages dir>" >&2
    exit 2
fi
stage=$(cd "$1" && pwd)
version=$2
arch=$3
mkdir -p "$4"
out=$(cd "$4" && pwd)
messages=$(cd "$5" && pwd)
here=$(cd "$(dirname "$0")" && pwd)
maintainer=${KEYSGATEWAY_PACKAGE_MAINTAINER:-Allied Bits Ltd. <info@alliedbits.com>}
# "Name <address>" with characters that are safe in the control file and in the sed substitution below.
if ! printf '%s' "$maintainer" | grep -Eq "^[A-Za-z0-9 .,'()-]+ <[A-Za-z0-9._+-]+@[A-Za-z0-9.-]+>\$"; then
    echo "pack.sh: KEYSGATEWAY_PACKAGE_MAINTAINER '$maintainer' is not of the form 'Name <user@domain>'" >&2
    exit 2
fi

case "$arch" in
    x64) deb_arch=amd64; rpm_arch=x86_64 ;;
    arm64) deb_arch=arm64; rpm_arch=aarch64 ;;
    *) echo "pack.sh: unknown architecture '$arch' (use x64 or arm64)" >&2; exit 2 ;;
esac
if ! printf '%s' "$version" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z][0-9A-Za-z.]*)?$'; then
    echo "pack.sh: '$version' is not a version major.minor.patch[-suffix] (suffix: letters, digits, dots)" >&2
    exit 2
fi
pkg_version=$(printf '%s' "$version" | sed 's/-/~/')
# The online user guide of this version (the release tag v<version>); the guide itself goes to /usr/share/doc.
guide_url="https://github.com/Allied-Bits-Ltd/KeysGateway/tree/v$version/docs/guide"
for f in KeysGateway.Server LICENSE.md LICENSE-Commercial-Internal-Server.md LICENSE-Commercial-Public-Server.md THIRD-PARTY-NOTICES.md appsettings.example.json build-manifest.json docs/README.md; do
    [ -f "$stage/$f" ] || { echo "pack.sh: the stage lacks $f" >&2; exit 1; }
done
[ -f "$messages/en.msg" ] || { echo "pack.sh: $messages lacks en.msg" >&2; exit 1; }
command -v dpkg-deb >/dev/null 2>&1 || { echo "pack.sh: dpkg-deb is not installed" >&2; exit 1; }
command -v rpmbuild >/dev/null 2>&1 || { echo "pack.sh: rpmbuild is not installed" >&2; exit 1; }

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
umask 022

# --- The file tree both packages are made of.
tree=$work/tree
install -d "$tree/opt/keysgateway" "$tree/usr/bin" "$tree/usr/lib/systemd/system" \
    "$tree/usr/share/doc/keysgateway" "$tree/usr/share/keysgateway/messages"
cp -R "$stage/." "$tree/opt/keysgateway/"
# The .env manifest is for installers that read the stage; documentation (the user guide included) and the example
# go to /usr/share/doc.
rm -f "$tree/opt/keysgateway/build-manifest.env"
for f in LICENSE.md LICENSE-Commercial-Internal-Server.md LICENSE-Commercial-Public-Server.md THIRD-PARTY-NOTICES.md appsettings.example.json; do
    mv "$tree/opt/keysgateway/$f" "$tree/usr/share/doc/keysgateway/$f"
done
mv "$tree/opt/keysgateway/docs" "$tree/usr/share/doc/keysgateway/guide"
install -m 0644 "$here/keysgateway.service" "$tree/usr/lib/systemd/system/keysgateway.service"
install -m 0755 "$here/keysgateway" "$tree/usr/bin/keysgateway"
# The icon (hicolor theme), for software centers and desktop tools that list the package; make-packages-linux.ps1 puts
# the files of assets/ into pack/icons.
for size in 16 24 32 48 128 512; do
    [ -f "$here/icons/keysgateway-$size.png" ] || { echo "pack.sh: $here/icons lacks keysgateway-$size.png" >&2; exit 1; }
    install -d "$tree/usr/share/icons/hicolor/${size}x${size}/apps"
    install -m 0644 "$here/icons/keysgateway-$size.png" "$tree/usr/share/icons/hicolor/${size}x${size}/apps/keysgateway.png"
done
[ -f "$here/icons/keysgateway.svg" ] || { echo "pack.sh: $here/icons lacks keysgateway.svg" >&2; exit 1; }
install -d "$tree/usr/share/icons/hicolor/scalable/apps"
install -m 0644 "$here/icons/keysgateway.svg" "$tree/usr/share/icons/hicolor/scalable/apps/keysgateway.svg"
cp "$messages"/*.msg "$tree/usr/share/keysgateway/messages/"
cat > "$tree/usr/share/doc/keysgateway/copyright" <<EOF
KeysGateway
Copyright (c) Allied Bits Ltd. All rights reserved.
Source: https://github.com/Allied-Bits-Ltd/KeysGateway

KeysGateway is source-available software, not open source. The license terms are in
/usr/share/doc/keysgateway/LICENSE.md (PolyForm Noncommercial License and PolyForm Free
Trial License), /usr/share/doc/keysgateway/LICENSE-Commercial-Internal-Server.md and
/usr/share/doc/keysgateway/LICENSE-Commercial-Public-Server.md (the commercial licenses);
the third-party components and their licenses are listed in
/usr/share/doc/keysgateway/THIRD-PARTY-NOTICES.md.

The user guide is in /usr/share/doc/keysgateway/guide; online:
$guide_url
EOF
# Modes: directories and executables 0755, everything else 0644 (nothing writable by group or others).
find "$tree" -type d -exec chmod 0755 {} +
find "$tree" -type f -exec chmod 0644 {} +
for f in opt/keysgateway/KeysGateway.Server opt/keysgateway/createdump usr/bin/keysgateway; do
    [ -f "$tree/$f" ] && chmod 0755 "$tree/$f"
done
for f in "$here/keysgateway" "$here/deb/preinst" "$here/deb/postinst" "$here/deb/prerm" "$here/deb/postrm" "$here/keysgateway.service" \
    "$here/rpm/keysgateway.spec" "$here/deb/control.in"; do
    if grep -q "$(printf '\r')" "$f"; then echo "pack.sh: $f has CR line endings" >&2; exit 1; fi
done

# --- .deb
deb_root=$work/deb
cp -a "$tree" "$deb_root"
install -d -m 0755 "$deb_root/DEBIAN"
changelog=$deb_root/usr/share/doc/keysgateway/changelog.Debian
cat > "$changelog" <<EOF
keysgateway ($pkg_version-1) stable; urgency=medium

  * KeysGateway $version.

 -- $maintainer  $(LC_ALL=C date -u -R)
EOF
gzip -9n "$changelog"
chmod 0644 "$changelog.gz"
installed_size=$(du -sk --exclude=DEBIAN "$deb_root" | cut -f1)
sed -e "s/@VERSION@/$pkg_version-1/" -e "s/@ARCH@/$deb_arch/" -e "s/@INSTALLED_SIZE@/$installed_size/" \
    -e "s|@MAINTAINER@|$maintainer|" -e "s|@GUIDE_URL@|$guide_url|" "$here/deb/control.in" > "$deb_root/DEBIAN/control"
for s in preinst postinst prerm postrm; do
    install -m 0755 "$here/deb/$s" "$deb_root/DEBIAN/$s"
done
(cd "$deb_root" && find . -path ./DEBIAN -prune -o -type f -printf '%P\n' | LC_ALL=C sort | xargs -d '\n' md5sum) > "$deb_root/DEBIAN/md5sums"
chmod 0644 "$deb_root/DEBIAN/control" "$deb_root/DEBIAN/md5sums"
deb_file="$out/keysgateway_${pkg_version}-1_${deb_arch}.deb"
# xz, not the zstd default of newer dpkg: older dpkg versions cannot read zstd.
dpkg-deb --root-owner-group -Zxz --build "$deb_root" "$deb_file"

# --- .rpm
rpm_top=$work/rpmbuild
mkdir -p "$rpm_top/BUILD" "$rpm_top/RPMS" "$rpm_top/SPECS" "$rpm_top/SRPMS" "$rpm_top/SOURCES" "$rpm_top/rpmdb"
# A private (empty) rpm database: the builder's own one may be missing or unreadable.
rpmbuild -bb --quiet --target "$rpm_arch" \
    --define "_topdir $rpm_top" \
    --define "_dbpath $rpm_top/rpmdb" \
    --define "_rpmformat 4" \
    --define "_build_name_fmt %%{NAME}-%%{VERSION}-%%{RELEASE}.%%{ARCH}.rpm" \
    --define "kg_version $pkg_version" \
    --define "kg_root $tree" \
    --define "kg_guide_url $guide_url" \
    "$here/rpm/keysgateway.spec"
rpm_file="$out/keysgateway-${pkg_version}-1.${rpm_arch}.rpm"
mv "$rpm_top/RPMS/keysgateway-${pkg_version}-1.${rpm_arch}.rpm" "$rpm_file"

echo "Made $deb_file"
echo "Made $rpm_file"
