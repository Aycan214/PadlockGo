"""Set F: written after every fix, run once with the final build. Nothing in
PadlockGo was changed because of it."""
# --- healthy servers that tempt a checker ----------------------------------
case("upper-case", cert=dict(names=["UPPER-CASE." + DOMAIN.upper()]), note="names are compared without regard to case")
case("hsts-extras", web=dict(hsts=["max-age=31536000; foo=bar; includeSubDomains; preload"]), note="RFC 6797 6.1: unknown directives are ignored")
case("rsa4096-chacha", cert=dict(key="rsa4096"), tls=dict(protocols="TLSv1.2 TLSv1.3", ciphers="ECDHE-RSA-CHACHA20-POLY1305"))
case("root-and-stranger", cert=dict(chain="leaf inter root strangerinter"), note="superfluous certificates")
case("fresh", cert=dict(start=-0.02, end=89.9), note="issued half an hour ago")
case("dhe-only", tls=dict(protocols="TLSv1.2", ciphers="DHE-RSA-AES256-GCM-SHA384:DHE-RSA-AES128-GCM-SHA256", dh=2048), note="old, but nothing below the limits")
case("hsts-min", web=dict(hsts=["max-age=15552000"]), note="half a year")
# --- faults ------------------------------------------------------------------
case("expired-an-hour", ["expired"], cert=dict(start=-90, end=-0.04))
case("starts-tomorrow", ["not_yet_valid"], cert=dict(start=0.9, end=90))
case("sibling-wildcard", ["wrong_host"], cert=dict(names=["*.other.unseen2.example"]))
case("ecdsa-self-signed", ["self_signed"], cert=dict(key="p256", issuer="self"))
case("ecdsa-stranger", ["not_trusted"], cert=dict(also="p256", also_with=dict(issuer="stranger")), note="the RSA certificate is fine")
case("md5-intermediate", ["weak_signature"], stack="old", cert=dict(issuer="md5inter"))
case("old-everything", ["tls10", "tls11", "sslv3", "des_3des", "rc4", "static_rsa", "weak_dh"], stack="old", tls=dict(protocols="SSLv3 TLSv1 TLSv1.1 TLSv1.2", ciphers="ECDHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES128-SHA:AES128-SHA:DES-CBC3-SHA:RC4-SHA", dh=1024))
case("null-static", ["null", "static_rsa"], stack="old", tls=dict(ciphers="ECDHE-RSA-AES128-GCM-SHA256:NULL-SHA256"))
case("cbc-static-last", ["static_rsa"], tls=dict(ciphers=MODERN["ciphers"] + ":ECDHE-RSA-AES128-SHA256:AES256-SHA256", prefer="off"))
case("hsts-negative", ["no_hsts"], web=dict(hsts=["max-age=-1"]))
case("hsts-text", ["no_hsts"], web=dict(hsts=["max-age=one-year; includeSubDomains"]))
case("expired-and-wrong", ["expired", "wrong_host"], cert=dict(names=["shop.other.example"], start=-120, end=-30))
case("late-and-plain", ["renew_now", "no_redirect", "no_hsts"], cert=dict(start=-88, end=2.2), web=dict(plain="content", hsts=[]))
