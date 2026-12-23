#!/usr/bin/env bash
# Installs the packages that task release:snapshot built into dist/ in clean Debian, Rocky Linux
# and Alpine containers. It checks what each one sets up, keeps and removes.
set -euo pipefail
cd "$(dirname "$0")/.."

debian=debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979
rocky=rockylinux/rockylinux:9-minimal@sha256:96aef88435673089451d3ca68780d3f68936f19a03b15b685bff54e55b6ef3a5
alpine=alpine:3.23@sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2

one() { compgen -G "dist/$1" | head -1 || { echo "no dist/$1: run task release:snapshot first" >&2; exit 1; }; }
deb=$(basename "$(one 'smm_*_amd64.deb')")
rpm=$(basename "$(one 'smm-*.x86_64.rpm')")
apk=$(basename "$(one 'smm_*_x86_64.apk')")

# checks that are the same everywhere, run inside each container after installing
# shellcheck disable=SC2016 # it expands in the container, not here
common='
set -eu
fail() { echo "FAIL: $*" >&2; exit 1; }
getent passwd smm | grep -q ":/var/lib/smm:" || fail "no smm user with its home in /var/lib/smm"
[ "$(stat -c "%U %a" /var/lib/smm)" = "smm 700" ] || fail "/var/lib/smm should belong to smm and only it: $(stat -c "%U %a" /var/lib/smm)"
smm --version | grep -q "^smm " || fail "smm --version"
su -s /bin/sh smm -c "smm --version" >/dev/null || fail "smm does not run as the smm user"
echo "{}" >/var/lib/smm/collector.json
chown smm:smm /var/lib/smm/collector.json
'
kept='[ -f /var/lib/smm/collector.json ] || fail "removing the package deleted the key"; getent passwd smm >/dev/null || fail "removing the package deleted the user"'

echo "== Debian: $deb"
docker run --rm -v "$PWD/dist:/dist:ro" "$debian" sh -c "
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq >/dev/null && apt-get install -y -qq --no-install-recommends systemd >/dev/null 2>&1
dpkg -i /dist/$deb >/dev/null
$common
test -f /usr/lib/systemd/system/smm-collector.service || fail 'no unit file'
systemd-analyze verify /usr/lib/systemd/system/smm-collector.service || fail 'the unit file does not verify'
dpkg -r smm >/dev/null
$kept
dpkg -i /dist/$deb >/dev/null
[ -f /var/lib/smm/collector.json ] || fail 'reinstalling lost the key'
dpkg -P smm >/dev/null
[ ! -e /var/lib/smm ] || fail 'purging kept /var/lib/smm'
! getent passwd smm >/dev/null || fail 'purging kept the user'
echo ok"

echo "== Rocky Linux: $rpm"
docker run --rm -v "$PWD/dist:/dist:ro" "$rocky" sh -c "
rpm -qpR /dist/$rpm | grep -qx shadow-utils || { echo 'FAIL: it should need shadow-utils, which has useradd' >&2; exit 1; }
rpm -i /dist/$rpm >/dev/null
$common
test -f /usr/lib/systemd/system/smm-collector.service || fail 'no unit file'
rpm -e smm
$kept
echo ok"

echo "== Alpine: $apk"
docker run --rm -v "$PWD/dist:/dist:ro" "$alpine" sh -c "
apk add -q --no-cache --allow-untrusted /dist/$apk >/dev/null
$common
[ -x /etc/init.d/smm-collector ] || fail 'no OpenRC service'
apk del -q smm
$kept
echo ok"
