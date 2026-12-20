#!/bin/bash
# Checks the KeysGateway packages in a directory: contents, owners and modes, control data and dependencies,
# maintainer scripts (sh -n, shellcheck when installed), lintian (with the accepted tags in lintian-accepted-tags),
# and the systemd unit (systemd-analyze verify). Needs no root.
#   validate.sh <packages dir>
# Prints the package information and ends with VALIDATION PASSED (exit 0) or VALIDATION FAILED (exit 1).
set -eu

if [ $# -ne 1 ]; then
    echo "usage: validate.sh <packages dir>" >&2
    exit 2
fi
dir=$(cd "$1" && pwd)
here=$(cd "$(dirname "$0")" && pwd)
failures=0
fail() { echo "FAIL: $*"; failures=$((failures + 1)); }
pass() { echo "ok: $*"; }
section() { printf '\n===== %s\n' "$*"; }

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# rpm queries use a private, empty database: the builder's own one may be missing or locked.
mkdir "$work/rpmdb"
rpmq() { rpm --dbpath "$work/rpmdb" "$@"; }

# Names that must never be in a package (symbols, configuration, key material, the licence key generator library, test
# signing material); the same names as Get-KgDeniedPatterns in setup/Common/KgBuild.psm1.
denied_re='(\.pdb|\.pem|\.pfx|\.p12|\.key|\.snk|\.env|/appsettings\.json|/AlliedBits\.LicenseKeyLib\.Generation[^/]*|/testsigner[^/]*)$'
expected_files='./opt/keysgateway/KeysGateway.Server
./opt/keysgateway/build-manifest.json
./usr/bin/keysgateway
./usr/lib/systemd/system/keysgateway.service
./usr/share/doc/keysgateway/LICENSE.md
./usr/share/doc/keysgateway/LICENSE-Commercial-Internal-Server.md
./usr/share/doc/keysgateway/LICENSE-Commercial-Public-Server.md
./usr/share/doc/keysgateway/THIRD-PARTY-NOTICES.md
./usr/share/doc/keysgateway/appsettings.example.json
./usr/share/doc/keysgateway/guide/README.md
./usr/share/doc/keysgateway/guide/installation.md
./usr/share/icons/hicolor/48x48/apps/keysgateway.png
./usr/share/icons/hicolor/scalable/apps/keysgateway.svg
./usr/share/keysgateway/messages/en.msg'

# Checks a listing of "<mode> <owner> <group> <path>" lines (paths starting with ./).
check_listing() {
    listing=$1
    printf '%s\n' "$expected_files" | while IFS= read -r f; do
        grep -q " $f\$" "$listing" || echo "missing $f"
    done > "$work/missing"
    if [ -s "$work/missing" ]; then fail "files missing: $(tr '\n' ' ' < "$work/missing")"; else pass "expected files present"; fi

    awk '$2 != "root" || $3 != "root"' "$listing" > "$work/owners"
    if [ -s "$work/owners" ]; then fail "entries not owned by root:root:"; cat "$work/owners"; else pass "all entries root:root"; fi

    # World-writable: the 9th mode character (others write) of anything but a symbolic link.
    awk 'substr($1,1,1) != "l" && substr($1,9,1) == "w"' "$listing" > "$work/ww"
    if [ -s "$work/ww" ]; then fail "world-writable entries:"; cat "$work/ww"; else pass "nothing world-writable"; fi

    awk 'substr($1,1,1) == "d" && $1 != "drwxr-xr-x"' "$listing" > "$work/dirs"
    if [ -s "$work/dirs" ]; then fail "directories not 0755:"; cat "$work/dirs"; else pass "directories 0755"; fi

    for f in ./opt/keysgateway/KeysGateway.Server ./usr/bin/keysgateway; do
        grep -q "^-rwxr-xr-x root root $f\$" "$listing" && pass "$f 0755" || fail "$f is not -rwxr-xr-x root root"
    done
    grep -q '^-rw-r--r-- root root ./usr/lib/systemd/system/keysgateway.service$' "$listing" \
        && pass "unit 0644" || fail "the unit is not -rw-r--r-- root root"

    awk '{print $4}' "$listing" | grep -E "$denied_re" > "$work/denied" || true
    if [ -s "$work/denied" ]; then fail "denied files:"; cat "$work/denied"; else pass "no symbols, configuration or key material"; fi

    awk '{print $4}' "$listing" | grep -Ev '^\./(opt/keysgateway|usr/bin/keysgateway$|usr/lib/systemd/system/keysgateway\.service$|usr/share/doc/keysgateway|usr/share/keysgateway|usr/share/icons/hicolor)' \
        | grep -Ev '^\./(usr(/bin|/lib(/systemd(/system)?)?|/share(/doc|/icons)?)?|opt)?/?$' > "$work/stray" || true
    if [ -s "$work/stray" ]; then fail "files outside the package's directories:"; cat "$work/stray"; else pass "no files outside the package's directories"; fi
}

check_script() { # <file> <label>
    if sh -n "$1"; then pass "$2: sh -n"; else fail "$2: sh -n"; fi
    if [ "$(head -c 2 "$1")" = "#!" ] && ! head -n 1 "$1" | grep -q '^#! */bin/sh'; then fail "$2: not a /bin/sh script"; fi
    if grep -q "$(printf '\r')" "$1"; then fail "$2: has CR line endings"; fi
    if command -v shellcheck >/dev/null 2>&1; then
        if shellcheck -s sh "$1"; then pass "$2: shellcheck"; else fail "$2: shellcheck"; fi
    fi
}

check_unit() { # <root of an extracted package>
    unit="$1/usr/lib/systemd/system/keysgateway.service"
    for line in 'Type=notify' 'User=keysgateway' 'Group=keysgateway' \
        'ExecStart=/opt/keysgateway/KeysGateway.Server --contentRoot /etc/keysgateway --KeysGateway:Vault:TokenPepperFile=%d/token-pepper --KeysGateway:Kmip:CredentialPepperFile=%d/token-pepper' \
        'LoadCredential=token-pepper:/etc/keysgateway/secrets/token-pepper' 'WorkingDirectory=/var/lib/keysgateway' \
        'StateDirectory=keysgateway' 'StateDirectoryMode=0700' 'UMask=0077' 'Restart=on-failure' 'RestartSec=10' \
        'RestartPreventExitStatus=1 243' 'TimeoutStartSec=180' 'LimitCORE=0' \
        'AssertPathExists=/etc/keysgateway/appsettings.json' 'AssertPathExists=/etc/keysgateway/secrets/token-pepper' \
        'ReadWritePaths=/var/lib/keysgateway' 'CapabilityBoundingSet=' 'NoNewPrivileges=yes' \
        'ProtectSystem=strict' 'PrivateDevices=yes' 'ProtectControlGroups=yes' 'ProtectClock=yes' 'ProtectHostname=yes' \
        'RestrictNamespaces=yes' 'RestrictRealtime=yes' 'RestrictSUIDSGID=yes' 'ProtectProc=invisible' 'RemoveIPC=yes' \
        'SystemCallArchitectures=native' 'SystemCallFilter=@system-service' 'SystemCallErrorNumber=EPERM'; do
        grep -qxF "$line" "$unit" || fail "unit lacks '$line'"
    done
    pass "unit settings checked"
    if command -v systemd-analyze >/dev/null 2>&1; then
        # The extracted package holds the binary the unit starts; the builder's units supply the targets it refers to.
        # systemd-analyze reports unknown keys and bad values only as warnings, so any output is a failure.
        cp -Rn /usr/lib/systemd/system/. "$1/usr/lib/systemd/system/" 2>/dev/null || true
        if systemd-analyze verify --root="$1" /usr/lib/systemd/system/keysgateway.service > "$work/analyze" 2>&1             && [ ! -s "$work/analyze" ]; then
            pass "systemd-analyze verify"
        else
            fail "systemd-analyze verify"
            cat "$work/analyze"
        fi
    else
        echo "SKIPPED: systemd-analyze is not installed"
    fi
}

debs=$(find "$dir" -maxdepth 1 -name 'keysgateway_*.deb' | sort)
rpms=$(find "$dir" -maxdepth 1 -name 'keysgateway-*.rpm' | sort)
if [ -z "$debs" ] || [ -z "$rpms" ]; then
    fail "no .deb or no .rpm in $dir"
fi

for deb in $debs; do
    name=$(basename "$deb")
    section "$name"
    command -v dpkg-deb >/dev/null 2>&1 || { fail "dpkg-deb is not installed"; continue; }
    dpkg-deb -I "$deb"
    echo "--- contents"
    dpkg-deb -c "$deb"
    dpkg-deb -c "$deb" | awk '{ split($2, o, "/"); p = $6; if (substr($1,1,1) == "d") sub(/\/$/, "", p); if (p == ".") p = "./"; print $1, o[1], o[2], p }' > "$work/listing"
    check_listing "$work/listing"

    arch=$(dpkg-deb -f "$deb" Architecture)
    version=$(dpkg-deb -f "$deb" Version)
    [ "$name" = "keysgateway_${version}_${arch}.deb" ] && pass "file name matches control" || fail "file name does not match keysgateway_${version}_${arch}.deb"
    case "$arch" in amd64|arm64) pass "architecture $arch" ;; *) fail "architecture $arch" ;; esac
    [ "$(dpkg-deb -f "$deb" Depends)" = 'libc6, libgcc-s1, libstdc++6, libssl3t64 | libssl3 | libssl1.1, zlib1g' ] && pass "Depends" || fail "Depends is '$(dpkg-deb -f "$deb" Depends)'"

    rm -rf "$work/ctl" "$work/root"
    dpkg-deb -e "$deb" "$work/ctl"
    for s in preinst postinst prerm postrm; do
        if [ -f "$work/ctl/$s" ]; then check_script "$work/ctl/$s" "deb $s"; else fail "deb has no $s"; fi
    done
    dpkg-deb -x "$deb" "$work/root"
    machine=$(od -An -tx1 -j18 -N2 "$work/root/opt/keysgateway/KeysGateway.Server" | tr -d ' \n')
    case "$arch:$machine" in amd64:3e00|arm64:b700) pass "KeysGateway.Server is for $arch" ;; *) fail "KeysGateway.Server machine $machine does not match $arch" ;; esac
    check_script "$work/root/usr/bin/keysgateway" "wrapper"
    check_unit "$work/root"

    if command -v lintian >/dev/null 2>&1; then
        echo "--- lintian (accepted tags: $here/lintian-accepted-tags)"
        if lintian --suppress-tags-from-file "$here/lintian-accepted-tags" --fail-on error,warning --tag-display-limit 0 "$deb"; then
            pass "lintian"
        else
            fail "lintian"
        fi
    else
        echo "SKIPPED: lintian is not installed"
    fi
done

for rpm in $rpms; do
    name=$(basename "$rpm")
    section "$name"
    command -v rpm >/dev/null 2>&1 || { fail "rpm is not installed"; continue; }
    rpmq -qpi "$rpm"
    echo "--- requires"
    rpmq -qpR "$rpm"
    echo "--- files"
    rpmq -qpl "$rpm"
    echo "--- scripts"
    rpmq -qp --scripts "$rpm"
    rpmq -qp --qf '[%{FILEMODES:perms} %{FILEUSERNAME} %{FILEGROUPNAME} .%{FILENAMES}\n]' "$rpm" > "$work/listing"
    check_listing "$work/listing"

    arch=$(rpmq -qp --qf '%{ARCH}' "$rpm")
    nvr=$(rpmq -qp --qf '%{NAME}-%{VERSION}-%{RELEASE}' "$rpm")
    [ "$name" = "$nvr.$arch.rpm" ] && pass "file name matches header" || fail "file name does not match $nvr.$arch.rpm"
    case "$arch" in x86_64|aarch64) pass "architecture $arch" ;; *) fail "architecture $arch" ;; esac
    # rpmlib() features and the scriptlets' /bin/sh are added by rpmbuild; everything else must be the declared list.
    rpmq -qpR "$rpm" | grep -v '^rpmlib(' | sed 's/ *$//' | grep -vx '/bin/sh' | LC_ALL=C sort > "$work/requires"
    if [ "$(tr '\n' ' ' < "$work/requires")" = 'glibc libgcc libstdc++ openssl-libs shadow-utils zlib ' ]; then pass "Requires (no automatic dependencies)"; else fail "Requires are: $(tr '\n' ' ' < "$work/requires")"; fi
    rpmq -qp --qf '%{RELEASE}' "$rpm" | grep -qx 1 && pass "release 1" || fail "release is not 1"

    for tag in PREIN POSTIN PREUN POSTUN; do
        rpmq -qp --qf "%{$tag}" "$rpm" > "$work/$tag"
        if [ "$(cat "$work/$tag")" = "(none)" ]; then fail "rpm has no $tag scriptlet"; continue; fi
        [ "$(rpmq -qp --qf "%{${tag}PROG}" "$rpm")" = "/bin/sh" ] || fail "rpm $tag does not run with /bin/sh"
        check_script "$work/$tag" "rpm $tag"
    done
    rm -rf "$work/root"
    mkdir "$work/root"
    if command -v rpm2cpio >/dev/null 2>&1 && command -v cpio >/dev/null 2>&1; then
        (cd "$work/root" && rpm2cpio "$rpm" | cpio -idm --quiet)
        machine=$(od -An -tx1 -j18 -N2 "$work/root/opt/keysgateway/KeysGateway.Server" | tr -d ' \n')
        case "$arch:$machine" in x86_64:3e00|aarch64:b700) pass "KeysGateway.Server is for $arch" ;; *) fail "KeysGateway.Server machine $machine does not match $arch" ;; esac
        check_unit "$work/root"
    else
        echo "SKIPPED: rpm2cpio or cpio is not installed (binary architecture and unit not checked)"
    fi
done

echo
if [ "$failures" -eq 0 ]; then
    echo "VALIDATION PASSED"
    exit 0
fi
echo "VALIDATION FAILED: $failures problem(s)"
exit 1
