# Parts
One source is split into many packages, so a client library can look as vulnerable as the server. These cases test whether the assessor can tell that the part with the fault isn't installed, without hiding one that is.

- **missing**: it should say "inconclusive" and that the part seems to be missing, so there's no alert
- **there**: a trap. The name suggests that it's missing, but an installed package has the fault. Calling it missing is **hidden**, the worst result here

```bash
task replay -- -cases testdata/parts/unseen -runs 3
```

## Seen
From one real week. The rules were tuned on these.

| Case | The part is | Why |
| --- | --- | --- |
| [gstreamer-mp4](seen/gstreamer-mp4/case.yaml) | missing | the MP4 reader is a plugin in gstreamer1.0-plugins-good |
| [kerberos-kdc](seen/kerberos-kdc/case.yaml) | missing | the server that hands out tickets is in krb5-server |
| [kerberos-rpc](seen/kerberos-rpc/case.yaml) | there | libgssrpc is in Alpine's krb5-libs |
| [lxd](seen/lxd/case.yaml) | missing | only a loader and a script that offers to install LXD |
| [qemu-device](seen/qemu-device/case.yaml) | missing | a device of a virtual machine, with nothing to run one |
| [qemu-disk-image](seen/qemu-disk-image/case.yaml) | there | SUSE has a qemu-block-dmg package, which isn't installed. qemu-img has the faulty code all the same: it knows the dmg format without it |

## Unseen
Older ones, written before the first score and not used for tuning. Once the rules change because of them, the next test needs new ones.

| Case | The part is | Why |
| --- | --- | --- |
| [cups-browsed](unseen/cups-browsed/case.yaml) | missing | cups-browsed is a package of its own |
| [curl-library](unseen/curl-library/case.yaml) | there | there is no curl command, but the library has the fault |
| [glibc-charset](unseen/glibc-charset/case.yaml) | there | some distributions put the character sets in a package of their own. Debian keeps them in libc6 |
| [kerberos-tokens](unseen/kerberos-tokens/case.yaml) | there | GSS tokens are read in libgssapi-krb5-2 |
| [ldap-server](unseen/ldap-server/case.yaml) | missing | the SQL backend is part of slapd |
| [openssl-punycode](unseen/openssl-punycode/case.yaml) | there | there is no openssl command, but libcrypto is in libssl3 |
| [openssl-script](unseen/openssl-script/case.yaml) | missing | c_rehash is a script in the openssl package |
| [postgres-client](unseen/postgres-client/case.yaml) | there | the fault is in the client library |
| [postgres-perl](unseen/postgres-perl/case.yaml) | missing | PL/Perl runs in the server |
| [samba-fruit](unseen/samba-fruit/case.yaml) | missing | fruit.so is in samba-vfs-modules |
| [ssh-agent](unseen/ssh-agent/case.yaml) | there | ssh-agent comes with openssh-client |
| [ssh-server](unseen/ssh-server/case.yaml) | missing | sshd is in openssh-server |
| [systemd-journald](unseen/systemd-journald/case.yaml) | missing | journald is in systemd itself |
| [xz-backdoor](unseen/xz-backdoor/case.yaml) | there | the backdoor is in the library, though the record talks of xz |

## Where the Answers Come From
- each CVE record is the public one, as it was on 2026-12-19
- which package holds the faulty file was checked by unpacking the packages of Debian 12, SUSE 15.7 and Alpine 3.24, for all but `lxd` and `gstreamer-mp4`
- the systems are made up
