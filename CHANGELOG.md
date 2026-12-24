# Changelog

## [v0.1.0] - unreleased

First version. The tool was called certgate while it was being written.

- 61 rules for certificates, browser trust, renewal, protocols, ciphers, HTTPS and
  HSTS, DNS and the consistency of several servers.
- Every address of a name is judged by itself. Before, a further address was only checked
  for an expired certificate or one for another name; a self-signed certificate, an unknown
  CA, a missing or expired intermediate, a small key or an old signature there went unnoticed.
  The same goes for old TLS versions, weak ciphers and a missing HSTS header. A finding that is
  not true of every address names the ones it is about. This costs two more connections for
  each further address, and up to ten for one with old settings; names with one address are
  checked as before.
- A baseline written in one language holds in the other: a finding about one of several
  certificates of a server had another identity in a Turkish report.
- An intermediate certificate that has expired is reported next to an expired server
  certificate too: renewing only the latter would leave the chain broken.
- A cipher that is broken and has no forward secrecy either is reported for both, the
  second as a remark: one change to the cipher list fixes them.
- One server gets 60 seconds in all, or what `--host-timeout` says. Whatever is open
  then is listed as not checked and never as good. A server that does not answer at
  first is asked a second time.
- In a log or a pipe, a line every ten seconds says which server is still being checked.
- A calendar of the days on which something stops working, and `--at` to look at
  any other day.
- Finds the hosts of a domain in the public certificate logs.
- STARTTLS for mail (SMTP, LMTP, IMAP, POP3, Sieve), NNTP, FTP, LDAP, XMPP, IRC,
  RDP and PostgreSQL.
- MySQL and MariaDB, only when a target says `mysql://`. These servers count connections
  without a login and block the address at `max_connect_errors` (100 by default), so
  such a check plans for 5 connections and never opens more than 10. It reads the
  certificate, the versions and the kinds of weak ciphers, and lists the rest as not
  checked. Checking often, from a machine that never logs in, still gets it blocked.
- Which clients can still connect: 23 of them, from Android 4.4, Windows 7 and Java 8 to
  today's browsers. It is worked out from what was read anyway, without any more
  connections. The terminal names those that can't, HTML and JSON have the whole table
  with the reason. What a maker does not publish or the server did not show counts as
  unknown. The sources are in `internal/clients/clients.json`.
- Reports in the terminal and as JSON, SARIF, Markdown, JUnit, HTML, GitLab Code
  Quality, GitHub annotations and SVG badge, in English and Turkish.
- GitHub Action, config file, baseline and ignore entries with an end date.
  While there is no release, the Action builds PadlockGo from its source.
- A comparison with six other tools, with the script that repeats it, in
  [`benchmarks/`](benchmarks/README.md).
