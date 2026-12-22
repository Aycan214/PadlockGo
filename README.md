# PadlockGo

A certificate, TLS and HTTPS check for your domains, by Larch Studios. It tells
you what is broken, and what will break on which day, before your visitors
notice.

> **Early development.** The rules planned for the first release are in and
> tested against real OpenSSL servers. The first public version is not out yet.

```sh
padlockgo example.com                       # find the hosts of a domain and check them all
padlockgo www.example.com --fail-on high    # one host, as a CI gate
```

It is a single binary. You need no account, and your results go nowhere.

## What breaks, and when

```
What breaks, and when
  13 Jan 2027   shop.example.com: The certificate expires soon and was not renewed (everyone)
  15 Mar 2027   api.example.com, www.example.com: Browsers will reject this chain on 15 March 2027 (Chrome, Edge, Firefox, Safari)
```

On 15 March 2027 Chrome, Edge, Firefox and Apple stop accepting public chains
with a P-256 CA certificate, no matter when they were issued. On the same day the
longest lifetime of a certificate drops to 100 days. `--at` shows any other day:

```sh
padlockgo example.com --at 2027-03-15
```

## What it finds

- **Certificate:** expired, wrong name, self-signed, weak key or hash, issued for
  too long, key that doesn't belong to it.
- **Trust:** what Chrome, Firefox, Apple and Windows each say, from their own root
  stores. Missing or expired intermediates, revocation, missing CT timestamps.
- **Renewal:** certificates that automation should have replaced by now, new ones
  that were issued but never installed, a CA that asks for a replacement, and CAA
  records that will block the next renewal.
- **TLS:** SSL 2.0 to TLS 1.3, every cipher and group the server accepts, small
  Diffie-Hellman groups, post-quantum key exchange. `--policy intermediate`
  compares it with the TLSRef (formerly Mozilla) guideline.
- **HTTPS:** redirects from HTTP, redirects back to HTTP, HSTS that is missing,
  invalid, short, or that locks visitors out of a subdomain.
- **All servers together:** an address of a name that still sends the old
  certificate or doesn't answer, one key used for many certificates, DNS aliases
  that point to nothing.

`padlockgo rules` lists every rule, `padlockgo rules trust.p256-ca` explains one.

## Your hosts are found for you

Every public certificate is written to public logs. For a registered domain such
as `example.com`, PadlockGo reads the names there and checks those hosts. It
guesses no names. Hosts behind a wildcard certificate don't appear in the logs;
the report says so, and you add them by hand:

```sh
padlockgo discover example.com > hosts.txt
padlockgo --hosts-file hosts.txt
```

It asks crt.sh, and Cert Spotter when crt.sh doesn't answer. Cert Spotter's free
quota is for personal use; with a key in `PADLOCKGO_CERTSPOTTER_TOKEN` it is asked
first. `--no-discover` checks only the hosts you name.

## Nothing is left out silently

If a server doesn't answer, limits connections or gives an unclear answer, the
report says what is missing and why. The verdict is then *incomplete* and the
gate fails. A finding that PadlockGo can't be sure about is marked **verify** and
never fails the gate.

| Exit code | Meaning |
|---|---|
| 0 | OK |
| 1 | A gate failed |
| 2 | Error, or nothing could be checked |
| 130 | Interrupted |

## In CI

Certificates break without a commit, so run it every day:

```yaml
name: TLS
on:
  schedule: [{ cron: "0 6 * * *" }]
  workflow_dispatch:
permissions:
  contents: read
  security-events: write
jobs:
  padlockgo:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: Aycan214/padlockgo@v0.1.0
        with:
          target: example.com
          fail-on: high
          min-days: 14
```

Anywhere else, run the binary and pick the formats you need:

```sh
padlockgo example.com --fail-on high --output-format json,sarif,junit,gitlab
```

`--html report.html` writes a report with filters in one file, `--badge tls.svg` a
badge, `--baseline old.json` ignores what you know already, and `--lang tr`
switches to Turkish.

Before you install a certificate, check the file. The key is only compared and
never shown:

```sh
padlockgo fullchain.pem --key privkey.pem
```

Internal servers, mail and databases work too:

```sh
padlockgo https://intranet.corp:8443 --ca-file corp-ca.pem
padlockgo smtp://mail.example.com imaps://mail.example.com postgres://db.example.com
padlockgo ldap://dc.corp rdp://office.corp xmpp://chat.example.com --ca-file corp-ca.pem
```

Protocols: `smtp`, `submission`, `lmtp`, `imap`, `pop3`, `sieve`, `nntp`, `ftp`,
`ldap`, `xmpp`, `xmpp-server`, `rdp` and `postgres` start in plain text and switch
to TLS; a server that can't is a finding. `smtps`, `imaps`, `pop3s`, `ldaps`,
`ftps` and `tls://host:port` use TLS from the start.

MySQL and MariaDB are left out on purpose. They block an address after 100
connections without a login, and a daily check would add to that count, for your
applications behind the same address as well. Check the server's certificate file
instead: `padlockgo server-cert.pem`.

## Config

`.padlockgo.yml` in the working directory; the command line wins over it.

```yaml
targets:
  - example.com
  - smtp://mail.example.com
fail-on: high
min-days: 14
skip: [dns.no-caa]
ignore:
  - rule: protocol.legacy-tls
    url: https://old-scanner.example.com
    reason: "warehouse scanners, replaced in spring"
    until: 2027-04-30
```

An ignored finding stays in the report with its reason. After `until` it counts
again.

## Good to know

- PadlockGo is gentle: ordinary handshakes, about 20 to 30 connections per host,
  two at a time per host and four per server. It exploits nothing and doesn't look for
  security holes in your application.
- It asks others only for public data: the logs above, the CA's revocation list
  and renewal window, and CAA records through Cloudflare or Google, or this
  machine's DNS server if both are blocked (`--resolver 10.0.0.53` uses your
  own). `--offline` switches all of that off.
- The root stores and logs are built in. `padlockgo update` downloads the current
  ones; a report tells you when they get old.
- Only scan servers you are allowed to scan.

## Build it

```sh
go build -o padlockgo .
```

## License

[MIT](LICENSE). The embedded data and the Go modules have their own licenses; see
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
