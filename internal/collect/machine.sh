# What a Linux machine runs. Sent to sh on the machine, so it has to work in any of them.
# It only reads. Nothing here needs root, writes a file or changes a setting.
LC_ALL=C PATH="$PATH:/usr/sbin:/sbin"
export LC_ALL PATH
have() { command -v "$1" >/dev/null 2>&1; }

echo "@@os"
cat /etc/os-release 2>/dev/null || cat /usr/lib/os-release 2>/dev/null

echo "@@kernel"
uname -s
uname -r
uname -m

echo "@@loaded"
cut -d ' ' -f 1 /proc/modules 2>/dev/null

echo "@@builtin"
cat "/lib/modules/$(uname -r)/modules.builtin" 2>/dev/null

echo "@@loadable"
cut -d : -f 1 "/lib/modules/$(uname -r)/modules.dep" 2>/dev/null

echo "@@modprobe"
cat /etc/modprobe.d/*.conf /run/modprobe.d/*.conf /usr/lib/modprobe.d/*.conf /lib/modprobe.d/*.conf 2>/dev/null |
	grep -E '^[[:space:]]*(install|blacklist)[[:space:]]'

# only what stops modules from loading: the rest of the command line can hold secrets
echo "@@refused"
tr ' ' '\n' </proc/cmdline 2>/dev/null | grep '^module_blacklist='
echo "modules_disabled=$(cat /proc/sys/kernel/modules_disabled 2>/dev/null)"

echo "@@cpu"
grep -m 1 -iE '^(flags|features)[[:space:]]*:' /proc/cpuinfo 2>/dev/null

echo "@@deb"
if have dpkg-query; then
	dpkg-query -W -f '${db:Status-Abbrev}\t${Package}\t${Version}\t${source:Package}\t${Maintainer}\t${source:Version}\n' 2>/dev/null
fi

echo "@@rpm"
if have rpm && ! have dpkg-query; then
	rpm -qa --qf '%{NAME}\t%|EPOCH?{%{EPOCH}:}:{}|%{VERSION}-%{RELEASE}\t%{SOURCERPM}\t%{VENDOR}\n' 2>/dev/null
fi

echo "@@apk"
awk '/^P:/ { p = substr($0, 3) } /^V:/ { v = substr($0, 3) } /^o:/ { o = substr($0, 3) } /^m:/ { m = substr($0, 3) }
	/^$/ { if (p != "") print p "\t" v "\t" o "\t" m; p = v = o = m = "" }
	END { if (p != "") print p "\t" v "\t" o "\t" m }' /lib/apk/db/installed 2>/dev/null

echo "@@snap"
# "looked" tells having none from not knowing
if ! have snap; then
	echo looked
elif snaps=$(snap list 2>/dev/null); then
	echo looked
	printf '%s\n' "$snaps" | awk 'NR > 1 { print $1 "\t" $2 "\t" $5 }'
fi

# names only: arguments can hold passwords
echo "@@processes"
for f in /proc/[0-9]*/comm; do cat "$f" 2>/dev/null; done | sort -u

echo "@@listening"
if have ss; then
	ss -H -tuln 2>/dev/null | awk '{ print $1 "\t" $5 }' | sort -u
fi

echo "@@end"
