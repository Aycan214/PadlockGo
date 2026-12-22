"""Set B: one deliberate fault per server, and healthy servers that tempt a
checker into a false alarm. `faults` is the intention; truth.py measures it.

Fault classes, and where "fault" comes from:
  expired, not_yet_valid   RFC 5280 4.1.2.5
  wrong_host               RFC 9525 (the common name does not count)
  self_signed, not_trusted RFC 5280 6; CA/B Baseline Requirements
  weak_signature           BR 7.1.3.2 (SHA-1), MD5
  weak_key                 BR 6.1.5 (RSA below 2048 bits)
  sslv2, sslv3             RFC 6176, RFC 7568
  tls10, tls11             RFC 8996
  null, anon, export       RFC 9325 4.1
  rc4                      RFC 7465
  des_3des                 RFC 9325 4.1 (less than 112 bits / 64-bit blocks), TLSRef
  weak_dh                  RFC 9325 4.4 (below 2048 bits)
  static_rsa               RFC 9325 4.1 (no forward secrecy)
  no_hsts                  RFC 6797, RFC 9325 3.2: no policy in effect
  no_redirect              http:// answers with content instead of https://
  downgrade                https:// sends visitors to http://
  renew_now                valid for less than a week and long issued
"""
DOMAIN = "bench.example"

MODERN = dict(protocols="TLSv1.2 TLSv1.3", ciphers="ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305")
OLDOK = dict(protocols="TLSv1.2", ciphers="ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384")

CASES = []


def case(name, faults=(), stack="new", cert=None, tls=None, web=None, note="", ignore=()):
    CASES.append(dict(ignore=list(ignore), name=name, host=f"{name}.{DOMAIN}", stack=stack, faults=sorted(faults), cert=cert or {}, tls={**(MODERN if stack == "new" else OLDOK), **(tls or {})}, web=web or {}, note=note))


# --- healthy servers -------------------------------------------------------
case("modern", note="TLS 1.2 and 1.3, RSA certificate, HSTS, redirect")
case("ecdsa", cert=dict(key="p256"))
case("tls13-only", tls=dict(protocols="TLSv1.3"))
case("tls12-only", tls=dict(protocols="TLSv1.2"))
case("two-certs", cert=dict(also="p256"), note="RSA and ECDSA certificate at once")
case("wildcard", cert=dict(names=["*." + DOMAIN]))
case("six-days", cert=dict(start=-2, end=4.6), note="short-lived certificate, a third used")
case("forty-seven-days", cert=dict(start=-25, end=22))
case("thirteen-months", cert=dict(start=-10, end=387))
case("extra-root", cert=dict(chain="leaf inter root"), note="allowed, only useless")
case("redirect-302", web=dict(redirect=302))
case("port-80-closed", web=dict(plain="closed"))
case("hsts-twice", web=dict(hsts=["max-age=63072000", "max-age=0"]), note="RFC 6797 8.1: the first header counts")
case("needs-sni", cert=dict(), web=dict(default_cert="other"), note="another certificate without SNI")
case("cbc-ecdhe", tls=dict(protocols="TLSv1.2", ciphers=OLDOK["ciphers"] + ":ECDHE-RSA-AES128-SHA256:ECDHE-RSA-AES256-SHA384"))
case("dhe-2048", tls=dict(ciphers=MODERN["ciphers"] + ":DHE-RSA-AES128-GCM-SHA256", dh=2048))
case("old-library", stack="old", note="OpenSSL 1.0.2 with safe settings")
case("camellia", stack="old", tls=dict(ciphers="ECDHE-RSA-AES128-GCM-SHA256:DHE-RSA-CAMELLIA256-SHA:DHE-RSA-CAMELLIA128-SHA", dh=2048))

# --- certificate -----------------------------------------------------------
case("expired-yesterday", ["expired"], cert=dict(start=-90, end=-1))
case("expired-long-ago", ["expired"], cert=dict(start=-800, end=-400))
case("not-yet-valid", ["not_yet_valid"], cert=dict(start=20, end=110))
case("three-days-left", ["renew_now"], cert=dict(start=-87, end=3.4))
case("one-day-left", ["renew_now"], cert=dict(start=-396, end=1.4))
case("wrong-name", ["wrong_host"], cert=dict(names=["www.other.example"]))
case("too-deep.wildcard", ["wrong_host"], cert=dict(names=["*." + DOMAIN]), note="a wildcard covers one label only")
case("common-name-only", ["wrong_host"], cert=dict(names=[], cn=True))
case("self-signed", ["self_signed"], cert=dict(issuer="self"))
case("unknown-ca", ["not_trusted"], cert=dict(issuer="stranger"))
case("no-intermediate", ["not_trusted"], cert=dict(chain="leaf"))
case("wrong-intermediate", ["not_trusted"], cert=dict(chain="leaf strangerinter"))
case("expired-intermediate", ["not_trusted"], cert=dict(issuer="expiredinter"))
case("sha1-leaf", ["weak_signature"], cert=dict(hash="sha1"))
case("sha1-intermediate", ["weak_signature"], cert=dict(issuer="sha1inter"))
case("md5-leaf", ["weak_signature"], stack="old", cert=dict(hash="md5"))
case("rsa-1024", ["weak_key"], stack="old", cert=dict(key="rsa1024"))

# --- protocols and ciphers -------------------------------------------------
case("tls10-tls11", ["tls10", "tls11"], tls=dict(protocols="TLSv1 TLSv1.1 TLSv1.2 TLSv1.3", ciphers=MODERN["ciphers"] + ":ECDHE-RSA-AES128-SHA:@SECLEVEL=0"))
case("tls11", ["tls11"], stack="old", tls=dict(protocols="TLSv1.1 TLSv1.2", ciphers="ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-SHA"))
case("only-tls10", ["tls10"], stack="old", tls=dict(protocols="TLSv1", ciphers="ECDHE-RSA-AES128-SHA"))
case("sslv3", ["sslv3"], stack="old", tls=dict(protocols="SSLv3 TLSv1.2", ciphers="ECDHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES128-SHA", dh=2048))
case("sslv2", ["sslv2"], ignore=["export", "rc4", "static_rsa", "des_3des", "anon", "null"], stack="old", tls=dict(protocols="SSLv2 TLSv1.2", ciphers="ECDHE-RSA-AES128-GCM-SHA256:SSLv2"), note="the ciphers of SSL 2 itself are not scored")
case("rc4", ["rc4"], stack="old", tls=dict(ciphers="ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-RC4-SHA"))
case("triple-des", ["des_3des"], stack="old", tls=dict(ciphers="ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-DES-CBC3-SHA"))
case("single-des", ["des_3des"], stack="old", tls=dict(ciphers="ECDHE-RSA-AES128-GCM-SHA256:EDH-RSA-DES-CBC-SHA", dh=2048))
case("null-cipher", ["null"], stack="old", tls=dict(ciphers="ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-NULL-SHA"))
case("anonymous", ["anon"], stack="old", tls=dict(ciphers="ECDHE-RSA-AES128-GCM-SHA256:AECDH-AES128-SHA"))
case("export", ["export", "weak_dh", "des_3des"], stack="old", tls=dict(ciphers="ECDHE-RSA-AES128-GCM-SHA256:EXP-EDH-RSA-DES-CBC-SHA", dh=512))
case("dh-512", ["weak_dh"], stack="old", tls=dict(ciphers="ECDHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES128-GCM-SHA256", dh=512))
case("dh-1024", ["weak_dh"], stack="old", tls=dict(ciphers="ECDHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES128-GCM-SHA256", dh=1024))
case("dh-1024-only", ["weak_dh"], tls=dict(protocols="TLSv1.2", ciphers="DHE-RSA-AES128-GCM-SHA256:@SECLEVEL=0", dh=1024))
case("static-rsa", ["static_rsa"], tls=dict(ciphers=MODERN["ciphers"] + ":AES128-GCM-SHA256"))
case("static-rsa-only", ["static_rsa"], stack="old", tls=dict(ciphers="AES256-GCM-SHA384"))

# --- website ---------------------------------------------------------------
case("no-hsts", ["no_hsts"], web=dict(hsts=[]))
case("hsts-zero", ["no_hsts"], web=dict(hsts=["max-age=0"]))
case("hsts-broken", ["no_hsts"], web=dict(hsts=["max-age: 31536000"]))
case("hsts-over-http-only", ["no_hsts"], web=dict(hsts=[], plain_hsts=True))
case("no-redirect", ["no_redirect"], web=dict(plain="content"))
case("redirects-to-http", ["downgrade", "no_redirect"], web=dict(plain="content", back=True))
case("second-server-expired", ["expired"], cert=dict(), web=dict(second="expired"), note="two addresses, one has the old certificate")

import os
if os.environ.get("SET") == "D":
    CASES.clear()
    DOMAIN = "unseen.example"
    exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "cases_d.py")).read())
if os.environ.get("SET") == "F":
    CASES.clear()
    DOMAIN = "unseen2.example"
    exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "cases_f.py")).read())
if os.environ.get("SET") == "G":
    CASES.clear()
    DOMAIN = "unseen3.example"
    exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "cases_g.py")).read())
