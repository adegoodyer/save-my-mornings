GHSA-cq9w-mv93-mxh7
Title: gravity.sh splices files.gravity unescaped into SQL
Core counterpart of FTL GHSA-pj9m-9623-2g75.

`gravity.sh` replaces the default gravity database path in `gravity_copy.sql` with `files.gravity` as is. A single quote in the value closes the `ATTACH DATABASE` literal and appends arbitrary statements, which `pihole-FTL sqlite3` runs as the `pihole` user, including `edit()` and thereby `system()`.

FTL v6.8 accepts a quote in file paths, so an admin can set such a value through the API. The fix doubles single quotes before the substitution; FTL rejects quotes and shell/SQL metacharacters in paths again.

One CVE covers this vulnerability in both Pi-hole FTL and Pi-hole Core. It is requested on FTL GHSA-pj9m-9623-2g75, which lists both packages; this advisory gets no CVE of its own.

Affected, in the project's own words: pi-hole <= 6.5. Fixed in 6.6
