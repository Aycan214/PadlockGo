# Security

Please report a vulnerability privately, through
[Report a vulnerability](https://github.com/Aycan214/padlockgo/security/advisories/new)
and not in a public issue. You get an answer within a week.

Only the latest release gets fixes.

## What PadlockGo does with your data

- Results stay on your computer. There is no telemetry.
- It sends the domain to crt.sh or Cert Spotter to find its hosts, host names to
  Cloudflare or Google to look up CAA records, and a certificate's serial number
  to the CA that issued it. `--offline` switches all of that off.
- A private key given with `--key` is only compared with the certificate. It is
  never printed, stored or sent.
- `PADLOCKGO_CERTSPOTTER_TOKEN` is sent to Cert Spotter only and is masked in
  every message.
- Certificates and redirects can name any address. PadlockGo downloads from public
  addresses only, so a hostile certificate can't make it reach into your network.
