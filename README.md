# krblint

A `krb5.conf` is usually copied from a wiki, edited once, and then left alone for years. When it is wrong the failure is rarely "this line is wrong": it is a ticket request that fails with a message about a realm, or a login that works for one user and not another, or a service that authenticates fine until the KDC starts refusing an enctype nobody remembers choosing.

krblint reads the file and reports the settings that break authentication or quietly weaken it.

```
$ krblint -f testdata/broken.conf
high   libdefaults.default_tgs_enctypes default_tgs_enctypes offers rc4-hmac: RC4 is deprecated and disabled by default in current KDC and client libraries
                                    -> remove it and keep aes256-cts-hmac-sha1-96 and aes128-cts-hmac-sha1-96
high   realms.corp.example.com      realm corp.example.com has an admin_server but no kdc
                                    -> add kdc = host:88; the admin server does not issue tickets
medium libdefaults.renew_lifetime   renew_lifetime (6h0m0s) is shorter than ticket_lifetime (25h0m0s)
                                    -> a ticket cannot be renewed for longer than its own lifetime, so the renew window is dead
medium libdefaults.rdns             rdns = true lets DNS decide the realm
                                    -> set rdns = false; an attacker who controls reverse DNS should not be able to choose your realm
low    libdefaults.default_realm    default_realm is "corp.example.com", which is not upper case
                                    -> AD matches realms case-insensitively, MIT and Heimdal compare exactly; use the case the KDC publishes
low    libdefaults.ticket_lifetime  ticket_lifetime is 25h0m0s, which is longer than a day
                                    -> long-lived tickets widen the window for a stolen credential to be reused
low    realms.corp.example.com      realm corp.example.com is not upper case
                                    -> use the case the KDC publishes; MIT and Heimdal compare exactly
low    logging                      there is no [logging] section
                                    -> set default = FILE:/var/log/krb5libs.log so client errors are findable

8 findings
```

The second one is the kind of thing that costs an afternoon: the realm block looks complete because it has an `admin_server`, but the admin server only serves password changes over kpasswd. Without a `kdc` line, no client can get a ticket at all.

## Building it

```
go build -o krblint .
```

Standard library only.

## Using it

```
krblint                       # lints /etc/krb5.conf
krblint -f ./krb5.conf
krblint -json -f ./krb5.conf | jq '.[] | select(.severity=="high")'
krblint -strict -f ./krb5.conf   # fail on any finding, for CI
```

| Flag | Default | Meaning |
|---|---|---|
| `-f` | `/etc/krb5.conf` | the file to lint |
| `-json` | off | print the findings as JSON |
| `-strict` | off | exit non-zero on any finding, not only on high ones |
| `-resolve` | off | also check that every `kdc` and `admin_server` hostname resolves |
| `-timeout` | 5s | DNS timeout per host under `-resolve` |
| `-version` | off | print the version and exit |

Exit codes: `0` when there are no high findings, `1` when there is at least one (or any finding under `-strict`), `2` when the file cannot be read or parsed. That makes it usable as a check in a configuration pipeline.

## What it checks

**Realm basics.** No `[libdefaults]` section at all, no `default_realm`, or an empty one. A realm written in lower case, which Active Directory accepts and MIT and Heimdal do not, because they compare realm names exactly.

**Enctypes.** `rc4-hmac`, the DES variants and triple DES, in `default_tgs_enctypes`, `default_tkt_enctypes` or `permitted_enctypes`. These still appear in copied configs and current releases disable most of them, so the result is a client that offers an enctype the KDC refuses and a ticket request that fails for reasons that look unrelated.

**Ticket lifetimes.** A `renew_lifetime` shorter than `ticket_lifetime`, which cannot work: a ticket cannot be renewed past its own lifetime. A `ticket_lifetime` longer than a day, which widens the window for a stolen credential.

**DNS behaviour.** `rdns = true`, which lets a reverse lookup decide which realm a host belongs to, so whoever controls reverse DNS for an address can choose your realm. A missing `rdns` line, which means the default applies and the default is not what most people assume. `dns_lookup_kdc = true` with no `[realms]` section, which leaves discovery entirely to SRV records.

**Realms and KDC entries.** A `[realms]` section with no realm blocks, a realm with no `kdc`, a realm with an `admin_server` but no `kdc`, and a KDC host written without a port.

**The small things.** A wildcard entry in `[domain_realm]`, where the mapping is already a suffix match, and a missing `[logging]` section, which is why the client errors are nowhere to be found when something does break.

## Limits

It reads the file and nothing else, unless you pass `-resolve`. It never contacts the KDC, so it cannot tell you that the realm name is right but the KDC is not listening, or that the enctype list is fine but the KDC has it disabled anyway. The two together are what actually break authentication.

`-resolve` is the one thing it can check over the network, and it is opt-in because it needs DNS: every `kdc` and `admin_server` hostname is looked up, and one that does not resolve is reported. A typo in a KDC hostname is invisible in the file and obvious there. It still does not speak Kerberos, so a host that resolves and is not listening still looks fine.

The parser handles the format as it appears in practice: sections, nested blocks, `#` and `;` comments, and keys with several whitespace-separated values. Macros, includes and environment expansion are not resolved, so a value that depends on one is checked as written.

The checks are the ones in the list above. It is not a validator for every tag in the file, and a clean result means "nothing I know to look for", not "this configuration is correct".

## Tests

```
go test ./...
```

The parser tests cover nested realm blocks, comments, and the two malformed shapes it rejects. The lint tests run against two fixtures: `testdata/good.conf`, which must produce no findings, and `testdata/broken.conf`, which must produce the five specific problems above and put the high ones first. There are also tests for a config with no `[libdefaults]` at all, for the lifetime parser across `h` and `d` suffixes, and for a KDC written without a port being reported as low severity.

The resolver check is tested with the lookup function swapped for a stub, so it runs with no network: a host that answers, a host that does not, two KDCs on one line, and a config with no realms at all.

## Licence

No licence yet. Open an issue if you want to use it and I will add one.
