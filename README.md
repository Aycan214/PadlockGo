# ⬡ PadlockGo

**Certificate, TLS and HTTPS Check for Your Domains** — *by Larch Studios*

[![Go](https://img.shields.io/badge/go-1.27+-6B8E7A?style=flat-square)](https://go.dev/)
[![CI](https://github.com/Aycan214/PadlockGo/actions/workflows/ci.yml/badge.svg)](https://github.com/Aycan214/PadlockGo/actions/workflows/ci.yml)
[![Rules](https://img.shields.io/badge/rules-61-DE8B4B?style=flat-square)](#what-it-finds)
[![Root stores](https://img.shields.io/badge/root_stores-Chrome_·_Firefox_·_Apple_·_Windows-6B8E7A?style=flat-square)](#what-it-finds)
[![License: MIT](https://img.shields.io/badge/license-MIT-ECEAE6?style=flat-square)](./LICENSE)

**PadlockGo** tells you what is broken on your servers, and what will break on
which day, before your visitors notice. Give it a domain: it finds the hosts,
checks certificates, chains, TLS versions, ciphers, HTTPS and renewal, and gives a
**Readiness Score (0–100)** with a clear verdict (`READY`, `NEEDS WORK` or
`NOT READY`) and a fix for every finding. One binary, no account, and your results
go nowhere.

<p align="center">
  <img src="./docs/assets/demo.gif" alt="PadlockGo checks four servers of a small shop, finds an expired certificate and one that is about to expire, then shows what would be broken on 15 March 2027" width="880" />
</p>

**[Quick start](#quick-start-60-seconds)** ·
**[Benchmarks](#benchmarks)** ·
**[What breaks, and when](#what-breaks-and-when)** ·
**[What it finds](#what-it-finds)** ·
**[Host discovery](#your-hosts-are-found-for-you)** ·
**[CI usage](#ci-usage)** ·
**[Mail and internal servers](#mail-databases-and-internal-servers)** ·
**[Changelog](./CHANGELOG.md)**

> **Early development.** The rules planned for the first release are in and
> tested against real OpenSSL servers.

---

## Benchmarks

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/scorecard-dark.svg">
  <img alt="PadlockGo against six other TLS checkers. Defects found on 36 servers it had never seen, first try: PadlockGo 30 of 32, testssl.sh 28, sslyze 26, sslscan 17. Accuracy (F1): PadlockGo 0.97, testssl.sh 0.92, sslyze 0.90, sslscan 0.69. Time per server: PadlockGo 0.3 seconds, testssl.sh 77, sslyze 1.9, sslscan 0.3. Connections per server: PadlockGo 15 to 35, sslscan 57 to 108, testssl.sh 139 to 247, sslyze 662 to 674. Defects on mail, database and chat servers: PadlockGo 17 of 17, 9 in its first run, sslyze 14, testssl.sh 11, sslscan 6. Known vulnerabilities such as Heartbleed: PadlockGo tries none, testssl.sh and sslyze do." src="docs/assets/scorecard-light.svg" width="760">
</picture>

OpenSSL and curl decide what is wrong with each server, not PadlockGo. Every
number, where the other tools are better and how to reproduce it:
**[benchmarks/README.md](./benchmarks/README.md)**.

---

## Quick Start (60 Seconds)

### Install

With [Go](https://go.dev/dl/):

```bash
go install github.com/Aycan214/padlockgo@latest
```

Or from the source, which also gets you the example below:

```bash
git clone https://github.com/Aycan214/PadlockGo.git
cd PadlockGo
go build -o padlockgo .        # Windows: go build -o padlockgo.exe .
./padlockgo install            # puts it on your PATH, no administrator rights
```

Ready-made downloads for Windows, macOS and Linux come with the first release.

### Your first check

```bash
padlockgo example.com                        # find the hosts of a domain and check them all
padlockgo www.example.com                    # one host
padlockgo www.example.com --at 2027-03-15    # what would be broken on that day?
padlockgo example.com --html report.html     # a report with filters, to open or share
```

No server at hand? Try the shop in the recording above, four small servers on your
own computer:

```bash
go run ./examples/broken-shop                                            # leave it running
padlockgo --hosts-file broken-shop.txt --ca-file broken-shop-ca.pem      # in a second terminal
```

### Reading the result

- **Readiness** is the overall score with a verdict, then one score per area:
  certificate, chain and browser trust, renewal, protocol versions, ciphers, HTTPS,
  DNS, and how your servers fit together.
- **What breaks, and when** lists the dates, with the browsers that are affected.
- **Findings** go from critical to info, each with the evidence and the fix.
- **Nothing is left out silently.** If a server doesn't answer, limits connections
  or gives an unclear answer, the report says what is missing and why. The verdict
  is then *incomplete* and the gate fails. A finding that PadlockGo can't be sure
  about is marked **verify** and never fails the gate.
- **Türkçe rapor:** `--lang tr` (or `PADLOCKGO_LANG=tr`).

| Exit code | Meaning |
|---|---|
| 0 | OK |
| 1 | A gate failed |
| 2 | Error, or nothing could be checked |
| 130 | Interrupted |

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
- **Every address of a name:** the second server that still sends the old certificate,
  a self-signed one or an old TLS version, or that doesn't answer.
- **All servers together:** one key used for many certificates, DNS aliases that point
  to nothing.
- **Who can still connect:** 23 clients, from Android 4.4, Windows 7 and Java 8 to
  today's browsers, worked out without any more connections.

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

## CI usage

Certificates break without a commit, so run it every day:

```yaml
# .github/workflows/tls.yml
name: TLS
on:
  schedule: [{ cron: "0 6 * * *" }]
  workflow_dispatch:

permissions:
  contents: read
  security-events: write   # findings in code scanning

jobs:
  padlockgo:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: Aycan214/PadlockGo@main
        with:
          target: example.com
          fail-on: high
          min-days: 14
```

Until the first release the action builds PadlockGo from source, which takes about
a minute more. For the inputs and outputs, see [`action.yml`](action.yml).

Anywhere else, run the binary and pick the formats you need:

```bash
padlockgo example.com --fail-on high --output-format json,sarif,junit,gitlab
```

`--badge tls.svg` writes a badge, and `--baseline old.json` ignores what you know
already.

Before you install a certificate, check the file. The key is only compared and
never shown:

```bash
padlockgo fullchain.pem --key privkey.pem
```

## Mail, databases and internal servers

```sh
padlockgo https://intranet.corp:8443 --ca-file corp-ca.pem
padlockgo smtp://mail.example.com imaps://mail.example.com postgres://db.example.com
padlockgo ldap://dc.corp rdp://office.corp xmpp://chat.example.com --ca-file corp-ca.pem
```

Protocols: `smtp`, `submission`, `lmtp`, `imap`, `pop3`, `sieve`, `nntp`, `ftp`,
`ldap`, `xmpp`, `xmpp-server`, `irc`, `rdp`, `postgres` and `mysql` start in plain
text and switch to TLS; a server that can't is a finding. `smtps`, `imaps`, `pop3s`,
`ldaps`, `ftps`, `ircs` and `tls://host:port` use TLS from the start.

MySQL and MariaDB block an address after 100 connections without a login, for your
applications behind the same address as well. So PadlockGo opens no more than 10,
usually 5, and lists what it didn't check. Don't run it every hour. Checking the
certificate file costs no connection at all: `padlockgo server-cert.pem`.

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

## Contributing & License

Issues and pull requests are welcome. Run `go test ./...` before sending a
change. The recording above is made with
[VHS](https://github.com/charmbracelet/vhs): `vhs docs/assets/demo.tape`.

PadlockGo is released under the [MIT License](./LICENSE). The embedded data and the
Go modules have their own licenses; see
[THIRD_PARTY_NOTICES.md](./THIRD_PARTY_NOTICES.md).
