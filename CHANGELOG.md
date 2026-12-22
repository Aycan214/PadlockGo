# Changelog

## [v0.1.0] - unreleased

First version. The tool was called certgate while it was being written.

- 61 rules for certificates, browser trust, renewal, protocols, ciphers, HTTPS and
  HSTS, DNS and the consistency of several servers.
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
- Reports in the terminal and as JSON, SARIF, Markdown, JUnit, HTML, GitLab Code
  Quality, GitHub annotations and SVG badge, in English and Turkish.
- GitHub Action, config file, baseline and ignore entries with an end date.
  While there is no release, the Action builds PadlockGo from its source.
- A comparison with six other tools, with the script that repeats it, in
  [`benchmarks/`](benchmarks/README.md).
