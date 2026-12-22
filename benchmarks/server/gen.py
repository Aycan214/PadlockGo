"""Makes the certificates and nginx files for set B, and /srv/hosts for both sets."""
import datetime, os, pathlib, re, subprocess, sys
from cases import CASES, DOMAIN

D = pathlib.Path("/srv/pki"); D.mkdir(parents=True, exist_ok=True)
NOW = datetime.datetime.now(datetime.timezone.utc)


def ssl(*a, **k):
    r = subprocess.run(["openssl", *map(str, a)], capture_output=True, text=True, **k)
    if r.returncode:
        sys.exit(" ".join(map(str, a)) + "\n" + r.stderr)


def day(n):
    return (NOW + datetime.timedelta(days=n)).strftime("%Y%m%d%H%M%SZ")


def key(name):
    f = D / f"{name}.key"
    if not f.exists():
        kind = name.split("-")[-1]
        if kind.startswith("rsa"):
            ssl("genpkey", "-quiet", "-algorithm", "RSA", "-pkeyopt", f"rsa_keygen_bits:{kind[3:]}", "-out", f)
        else:
            ssl("genpkey", "-quiet", "-algorithm", "EC", "-pkeyopt", f"ec_paramgen_curve:P-{kind[1:]}", "-out", f)
    return f


def cert(name, k, subject, ext, start, end, issuer=None, hash="sha256"):
    """issuer is (certificate name, key); None signs with the key itself."""
    crt, csr, cnf = D / f"{name}.crt", D / f"{name}.csr", D / f"{name}.cnf"
    cnf.write_text("[e]\n" + "\n".join(ext) + "\n")
    ssl("req", "-new", "-key", key(k), "-subj", subject, "-out", csr)
    signer = ["-CA", D / f"{issuer[0]}.crt", "-CAkey", key(issuer[1])] if issuer else ["-signkey", key(k)]
    ssl("x509", "-req", "-in", csr, *signer, "-" + hash, "-not_before", day(start), "-not_after", day(end), "-extfile", cnf, "-extensions", "e", "-out", crt)
    return crt


CA = ["basicConstraints=critical,CA:TRUE", "keyUsage=critical,keyCertSign,cRLSign", "subjectKeyIdentifier=hash", "authorityKeyIdentifier=keyid"]
cert("root", "root-rsa4096", "/O=Bench Trust/CN=Bench Root", CA, -900, 3000)
cert("strangerroot", "stranger-rsa4096", "/O=Stranger/CN=Stranger Root", CA, -900, 3000)
cert("inter", "inter-rsa3072", "/O=Bench Trust/CN=Bench CA 1", CA, -850, 1500, ("root", "root-rsa4096"))
cert("sha1inter", "sha1inter-rsa3072", "/O=Bench Trust/CN=Bench CA SHA1", CA, -850, 1500, ("root", "root-rsa4096"), "sha1")
cert("expiredinter", "expiredinter-rsa3072", "/O=Bench Trust/CN=Bench CA Old", CA, -850, -5, ("root", "root-rsa4096"))
cert("strangerinter", "strangerinter-rsa3072", "/O=Stranger/CN=Stranger CA", CA, -850, 1500, ("strangerroot", "stranger-rsa4096"))
if DOMAIN == "unseen.example":
    cert("cross", "root-rsa4096", "/O=Bench Trust/CN=Bench Root", CA, -1500, -20, ("strangerroot", "stranger-rsa4096"))
    cert("root1", "root1-rsa4096", "/O=Bench Trust/CN=Bench Root 1", CA, -2000, 1500, hash="sha1")
    cert("inter1", "inter1-rsa3072", "/O=Bench Trust/CN=Bench CA 2", CA, -850, 1400, ("root1", "root1-rsa4096"))
    cert("ncinter", "ncinter-rsa3072", "/O=Bench Trust/CN=Bench CA for example.org", CA + ["nameConstraints=critical,permitted;DNS:example.org"], -850, 1500, ("root", "root-rsa4096"))
    cert("inter0", "inter0-rsa3072", "/O=Bench Trust/CN=Bench CA 0", ["basicConstraints=critical,CA:TRUE,pathlen:0"] + CA[1:], -850, 1500, ("root", "root-rsa4096"))
    cert("deepinter", "deepinter-rsa3072", "/O=Bench Trust/CN=Bench CA deep", CA, -800, 1400, ("inter0", "inter0-rsa3072"))
    cert("smallinter", "smallinter-rsa1024", "/O=Bench Trust/CN=Bench CA small", CA, -850, 1500, ("root", "root-rsa4096"))
if DOMAIN == "unseen2.example":
    cert("md5inter", "md5inter-rsa3072", "/O=Bench Trust/CN=Bench CA MD5", CA, -850, 1500, ("root", "root-rsa4096"), "md5")
if DOMAIN == "unseen3.example":
    cert("futureinter", "futureinter-rsa3072", "/O=Bench Trust/CN=Bench CA Next", CA, 5, 1500, ("root", "root-rsa4096"))
    cert("root1", "root1-rsa4096", "/O=Bench Trust/CN=Bench Root 9", CA, -2000, 1500)
    cert("inter9", "inter9-rsa3072", "/O=Bench Trust/CN=Bench CA 9", CA, -850, 1400, ("root1", "root1-rsa4096"))
CAKEY = {n: f"{n}-rsa3072" for n in ("inter", "sha1inter", "expiredinter", "strangerinter", "inter1", "ncinter", "inter0", "deepinter", "md5inter", "futureinter", "inter9")}
CAKEY["smallinter"] = "smallinter-rsa1024"


def leaf(c, name, host, spec):
    k = "leaf-" + spec.get("key", "rsa2048")
    names = spec.get("names", [host])
    ext = ["basicConstraints=critical,CA:FALSE", "extendedKeyUsage=" + spec.get("eku", "serverAuth"), "keyUsage=critical,digitalSignature" + (",keyEncipherment" if "rsa" in k else ""), "subjectKeyIdentifier=hash"]
    if names:
        ext.append("subjectAltName=" + ",".join("DNS:" + n for n in names))
    subject = "/CN=" + (host if spec.get("cn") or not names else names[0])
    issuer = {"stranger": "strangerinter"}.get(spec.get("issuer"), spec.get("issuer", "inter"))
    signer = None if issuer == "self" else (issuer, CAKEY[issuer])
    if signer:
        ext.append("authorityKeyIdentifier=keyid")
    cert(name, k, subject, ext, spec.get("start", -10), spec.get("end", 80), signer, spec.get("hash", "sha256"))
    chain = ["leaf"] if issuer == "self" else spec.get("chain", "leaf " + issuer).split()
    pem = D / f"{name}.pem"
    pem.write_text("".join((D / f"{name if x == 'leaf' else x}.crt").read_text() for x in chain))
    return pem, key(k)


conf, hosts = {"new": [], "old": []}, []
n = 0


def server(c, ip, pem, k, default=False, name=None):
    t, w = c["tls"], c["web"]
    lines = [f"listen {ip}:443 ssl{' default_server' if default else ''};", f"server_name {name or c['host']};", f"ssl_certificate {pem};", f"ssl_certificate_key {k};",
             f"ssl_protocols {t['protocols']};", f"ssl_ciphers {t['ciphers']};", f"ssl_prefer_server_ciphers {t.get('prefer', 'on')};", "ssl_session_timeout 5m;"]
    if "also" in c["cert"]:
        p2, k2 = leaf(c, c["name"] + ".2", c["host"], {**c["cert"], "key": c["cert"]["also"], **c["cert"].get("also_with", {})})
        lines += [f"ssl_certificate {p2};", f"ssl_certificate_key {k2};"]
    if "dh" in t:
        lines.append(f"ssl_dhparam /srv/dh{t['dh']}.pem;")
    for h in w.get("hsts", ["max-age=63072000; includeSubDomains"]):
        lines.append(f'add_header Strict-Transport-Security "{h}" always;')
    lines.append(f"return 301 http://{c['host']}/;" if w.get("back") else 'default_type text/html; return 200 "<!doctype html><title>ok</title>ok\\n";')
    return "server { " + "\n  ".join(lines) + " }\n"


for c in CASES:
    n += 1
    ip = f"10.77.0.{n}"
    pem, k = leaf(c, c["name"], c["host"], c["cert"])
    w, out = c["web"], conf[c["stack"]]
    hosts.append((ip, c["host"]))
    if w.get("default_cert"):
        p2, k2 = leaf(c, c["name"] + ".default", "default.other.example", {})
        out.append(server(c, ip, p2, k2, True, "_"))
    if w.get("default_reject"):
        out.append(f"server {{ listen {ip}:443 ssl default_server; ssl_reject_handshake on; }}\n")
    out.append(server(c, ip, pem, k))
    ips = [ip]
    if w.get("second"):
        ip2 = f"10.77.2.{n}"
        p2, k2 = leaf(c, c["name"] + ".second", c["host"], {"names": ["other-name." + DOMAIN]} if w["second"] == "othername" else {"issuer": "self"} if w["second"] == "selfsigned" else {"start": -120, "end": -30})
        out.append(server(c, ip2, p2, k2))
        hosts.append((ip2, c["host"])); ips.append(ip2)
    if w.get("plain") != "closed":
        head = 'add_header Strict-Transport-Security "max-age=63072000" always; ' if w.get("plain_hsts") else ""
        body = 'default_type text/html; return 200 "<!doctype html><title>plain</title>plain\\n";' if w.get("plain") == "content" else f"return {w.get('redirect', 301)} https://$host$request_uri;"
        if w.get("plain") == "home":
            body = f'location = / {{ return 302 http://$host/home; }} location / {{ default_type text/html; return 200 "<!doctype html><title>home</title>home\\n"; }}'
        for i in ips:
            out.append(f"server {{ listen {i}:80; server_name {c['host']}; {head}{body} }}\n")

top = "worker_processes 2; error_log /tmp/%s.err; pid /tmp/%s.pid; events { worker_connections 4096; }\nhttp { access_log /tmp/%s.log; server_names_hash_bucket_size 256; server_names_hash_max_size 4096; server_tokens off;\n"
for s in conf:
    pathlib.Path(f"/srv/{s}.conf").write_text(top % (s, s, s) + "".join(conf[s]) + "}\n")

# Set A: badssl.com's own files. nginx-old is OpenSSL 1.0.2, which has no
# security levels and no ChaCha20; the rest of the lists stays as it is.
site = pathlib.Path("/var/www/badssl/_site")
for f in site.rglob("*.conf"):
    t = f.read_text()
    t2 = re.sub(r"listen (\d+)(?=[ ;])", r"listen 10.77.1.1:\1", t.replace("@SECLEVEL=0:", ""))
    if t2 != t:
        f.write_text(t2)
pathlib.Path("/srv/badssl.conf").write_text((top % (("badssl",) * 3)).replace("server_names_hash_bucket_size 256; ", "") + f"include {site}/nginx.conf;\n}}\n")
names = set()
for f in site.glob("domains*/*/*.conf"):
    for line in f.read_text().splitlines():
        if m := re.match(r"\s*server_name\s+([^;]+);", line):
            names.update(x for x in m[1].split() if x.endswith("badssl.example"))
hosts += [("10.77.1.1", h) for h in sorted(names)]
pathlib.Path("/srv/hosts").write_text("".join(f"{i} {h}\n" for i, h in hosts))
