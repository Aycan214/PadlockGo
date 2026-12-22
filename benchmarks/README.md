# Benchmarks

**Does a TLS checker find what is wrong with a server, without calling healthy
servers broken?** PadlockGo and six other free tools checked the same servers on
the same machine, each at a fixed version.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../docs/assets/scorecard-dark.svg">
  <img alt="PadlockGo against six other TLS checkers; every number is in the tables below" src="../docs/assets/scorecard-light.svg" width="760">
</picture>

**What is wrong with a server is measured, not claimed.** OpenSSL 3.5, OpenSSL 1.0.2
and curl ask each server before any tool runs. What counts as a defect comes from
the standards: RFC 5280, 6176, 6797, 7465, 7568, 8996, 9325 and 9525, and the
CA/Browser Forum's Baseline Requirements.

## 36 new servers

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../docs/assets/accuracy-dark.svg">
  <img alt="F1 on 36 new servers: PadlockGo 0.97, testssl.sh 0.92, sslyze 0.90, sslscan 0.69, tlschecker 0.64, tlsx 0.40, nmap 0.40" src="../docs/assets/accuracy-light.svg" width="760">
</picture>

This is the number to compare. The servers were kept apart from the work on PadlockGo
until this run, and every tool ran once: 13 healthy servers that tempt a checker, and
23 with 32 defects that the older sets don't have, such as a bad second certificate,
a CA that isn't valid yet, or two HSTS headers.

| Tool | Version | Defects found (32) | False alarms | F1 | F1 without HTTP rules | Median time |
|---|---|---:|---:|---:|---:|---:|
| **PadlockGo** | first try, `e303272` | **30** | 0 | **0.97** | **0.96** | 0.3 s |
| testssl.sh | 3.2.5 | 28 | 1 | 0.92 | 0.93 | 77.2 s |
| sslyze | 7.0.1 | 26 | 0 | 0.90 | 0.95 | 1.9 s |
| sslscan | 2.2.5 | 17 | 0 | 0.69 | 0.74 | 0.3 s |
| tlschecker | 3.2.1 | 15 | 0 | 0.64 | 0.68 | 0.3 s |
| tlsx | 1.5.0 | 8 | 0 | 0.40 | 0.43 | 0.5 s |
| nmap | 7.95 | 8 | 0 | 0.40 | 0.43 | 0.6 s |

- **F1 without HTTP rules** leaves out HSTS and redirects, which sslscan, tlsx,
  tlschecker and nmap don't judge.
- **Found** means the tool calls it a problem. Several tools print the fact and
  leave the judgement to you: testssl.sh shows 31 of the 32, sslyze 29.
- **What PadlockGo missed:** a name with two addresses, where the second server has a
  self-signed certificate. That is a serious one, because it called the site ready.
  And an intermediate certificate that had expired together with the server's own;
  it only named the latter. Both are fixed since, so a new run finds all 32, which is
  no longer independent.
- **testssl.sh's false alarm** is a certificate with 34 days left, which it already
  warns about. One server has two addresses. testssl.sh asks DNS for them, and our test
  has none, so we ran it once per address.

### The 20 servers before them

| Tool | Version | Defects found (23) | False alarms | F1 | F1 without HTTP rules |
|---|---|---:|---:|---:|---:|
| **PadlockGo** | first try, `e74d1fd` | **22** | 0 | **0.98** | **0.97** |
| testssl.sh | 3.2.5 | 18 | 0 | 0.88 | 0.88 |
| sslyze | 7.0.1 | 17 | 0 | 0.85 | 0.94 |
| sslscan | 2.2.5 | 13 | 0 | 0.72 | 0.81 |
| tlschecker | 3.2.1 | 12 | 0 | 0.69 | 0.77 |
| tlsx | 1.5.0 | 8 | 1 | 0.50 | 0.57 |
| nmap | 7.95 | 5 | 0 | 0.36 | 0.42 |

- **What PadlockGo missed:** a cipher that doesn't encrypt and has no forward
  secrecy either. It reported the first as high and didn't add the second. It does now.
- **What we got wrong:** we had labelled a server with only DHE ciphers as healthy.
  No current browser can open it. testssl.sh showed that in its browser table;
  PadlockGo has had a critical rule for it since then.

## badssl.com and our own servers

112 servers: badssl.com's own configuration, run on this computer, and servers with
one deliberate defect each, next to healthy ones that tempt a checker. We fixed
PadlockGo with the help of these servers, so **its last line is not an independent
result**.

| Tool | Defects found (84) | False alarms | F1 | F1 without HTTP rules |
|---|---:|---:|---:|---:|
| PadlockGo, first run | 82 | 73 | 0.69 | 0.65 |
| PadlockGo, now | 84 | 0 | 1.00 | 1.00 |
| sslyze | 65 | 0 | 0.87 | 0.96 |
| testssl.sh | 73 | 17 | 0.84 | 0.86 |
| tlschecker | 47 | 0 | 0.72 | 0.80 |
| sslscan | 43 | 0 | 0.68 | 0.75 |
| nmap | 27 | 0 | 0.49 | 0.55 |
| tlsx | 23 | 1 | 0.43 | 0.48 |

The 73 false alarms had one cause: SSL 3.0 can't say which site it wants, the server
answered with the certificate of another one, and PadlockGo judged that as well.
testssl.sh falls into the same trap on 8 of the servers.

## Mail, databases, chat and directories

24 real servers that start in plain text and switch to TLS: Postfix, Dovecot,
vsftpd, PostgreSQL, MariaDB, OpenLDAP, Prosody and xrdp.

| Tool | Defects found (17) | False alarms | F1 | Not readable |
|---|---:|---:|---:|---:|
| PadlockGo, first run | 9 | 0 | 0.69 | 11 |
| PadlockGo, now | 17 | 0 | 1.00 | 0 |
| sslyze | 14 | 0 | 0.90 | 4 |
| testssl.sh | 11 | 0 | 0.79 | 4 |
| sslscan | 6 | 0 | 0.52 | 2 |
| nmap | 1 | 0 | 0.11 | 0 |

In its first run PadlockGo didn't know LDAP, XMPP, RDP, Sieve and MySQL; they were
added because of this test, so its last line is not independent. tlsx and tlschecker don't support STARTTLS.

## Connections

Counted by the server's own kernel, one tool at a time, on three healthy servers:

| Tool | Modern | Old library | Mozilla intermediate |
|---|---:|---:|---:|
| **PadlockGo** | **23** | **15** | **35** |
| tlschecker | 46 | 41 | 77 |
| nmap | 69 | 59 | 148 |
| sslscan | 108 | 57 | 98 |
| testssl.sh | 163 | 139 | 247 |
| tlsx | 395 | 396 | 1,142 |
| sslyze | 671 | 662 | 674 |

testssl.sh and sslyze also test for vulnerabilities here; without that they need
fewer.

## Where the other tools are better

- **testssl.sh, sslyze and sslscan try known attacks** such as Heartbleed, ROBOT
  and CCS injection. PadlockGo never does, so use one of them for that.
- **sslscan and testssl.sh read MySQL and MariaDB in full.** These servers block an
  address after 100 connections without a login, so PadlockGo opens at most 10 and
  says what it didn't check. They know telnet as well.
- **tlschecker and sslscan are a little faster** on most servers.

Not compared: SSL Labs, which only runs as a service and can't reach local servers,
and Hardenize (Red Sift), which is a paid service.

## Limits

- We wrote PadlockGo, and we chose which defects are in the test.
- 36 servers are few. One defect more or less changes F1 by about 0.02.
- A script of ours turns each tool's output into the same list of defects. We
  checked the raw output wherever a tool looked worse than expected, and fixed
  several mistakes that had counted against the others. See
  [`score.py`](score.py).
- Measured on 22 December 2026 on one Windows 11 computer, in Docker containers.
  For the older sets the program was still called certgate; only the name has changed.

## Run it yourself

Docker, Go and Python are enough:

```bash
benchmarks/run.sh latest                   # the 36 new servers, all tools
benchmarks/run.sh fresh                    # the 20 before them
benchmarks/run.sh own padlockgo sslyze     # badssl.com and ours, the tools you name
benchmarks/run.sh mail
benchmarks/run.sh connections
python benchmarks/charts.py                # draws the pictures from results.json
```

The first run builds the servers, with an OpenSSL from 2019 for everything that is
switched off today. testssl.sh needs about a minute per server.
