"""Measures the real state of every server with OpenSSL and curl only.
Runs inside the server container; prints one JSON object per host."""
import concurrent.futures, datetime, json, re, subprocess, sys
from cases import CASES

OLD, NEW = "/opt/nginx-old/openssl", "openssl"
NOW = datetime.datetime.now(datetime.timezone.utc)
CLASSES = "expired not_yet_valid renew_now wrong_host self_signed not_trusted weak_signature weak_key sslv2 sslv3 tls10 tls11 null anon export rc4 des_3des weak_dh static_rsa no_hsts no_redirect downgrade".split()


def run(*a, stdin=""):
    try:
        r = subprocess.run(a, input=stdin, capture_output=True, text=True, errors="replace", timeout=20)
        return r.stdout + r.stderr
    except subprocess.TimeoutExpired:
        return "TIMEOUT"


def old(ip, port, host, *a):
    """One handshake with OpenSSL 1.0.2: (cipher or "", output)."""
    sni = [] if "-ssl2" in a else ["-servername", host]
    out = run(OLD, "s_client", "-connect", f"{ip}:{port}", *sni, *a)
    m = re.search(r"^\s*Cipher\s*:\s*(\S+)", out, re.M)
    return (m[1] if m and m[1] not in ("0000", "(NONE)") else ""), out


def chain(ip, port, host):
    out = run(NEW, "s_client", "-connect", f"{ip}:{port}", "-servername", host, "-showcerts", "-cipher", "ALL:COMPLEMENTOFALL:@SECLEVEL=0", "-min_protocol", "TLSv1")
    pems = re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", out, re.S)
    if not pems:
        _, out = old(ip, port, host, "-showcerts", "-cipher", "ALL:COMPLEMENTOFALL")
        pems = re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", out, re.S)
    return pems


def info(pem):
    t = run(NEW, "x509", "-noout", "-text", "-certopt", "no_sigdump,no_pubkey", stdin=pem) + run(NEW, "x509", "-noout", "-text", stdin=pem)
    when = lambda k: datetime.datetime.strptime(re.search(k + r"\s*: (.+?) GMT", t)[1], "%b %d %H:%M:%S %Y").replace(tzinfo=datetime.timezone.utc)
    return dict(start=when("Not Before"), end=when("Not After"), sig=re.search(r"Signature Algorithm: (\S+)", t)[1], bits=int(re.search(r"Public-Key: \((\d+) bit", t)[1]),
                rsa="rsaEncryption" in t, names=re.findall(r"DNS:([^\s,]+)", t), issuer=re.search(r"Issuer: ?(.*)", t)[1], subject=re.search(r"Subject: ?(.*)", t)[1])


def covers(pattern, host):
    p, h = pattern.lower().split("."), host.lower().split(".")
    return len(p) == len(h) and (p[0] == "*" or p[0] == h[0]) and p[1:] == h[1:]


def server(ip, port, host):
    f, detail = {}, {}
    vers = {}
    for flag, name in (("-ssl2", "sslv2"), ("-ssl3", "sslv3"), ("-tls1", "tls10"), ("-tls1_1", "tls11"), ("-tls1_2", "tls12")):
        c, _ = old(ip, port, host, flag, *([] if flag == "-ssl2" else ["-cipher", "ALL:COMPLEMENTOFALL"]))
        vers[name] = bool(c)
    for name in ("sslv2", "sslv3", "tls10", "tls11"):
        f[name] = vers[name]
    out = run(NEW, "s_client", "-connect", f"{ip}:{port}", "-servername", host, "-tls1_3")
    vers["tls13"] = "TLSv1.3, Cipher is TLS" in out
    detail["versions"] = [v for v in vers if vers[v]]
    classes = {"null": "eNULL", "anon": "aNULL", "export": "EXP", "rc4": "RC4", "des_3des": "DES:3DES", "static_rsa": "kRSA"}
    flags = [x for x, n in (("-ssl3", "sslv3"), ("-tls1", "tls10"), ("-tls1_1", "tls11"), ("-tls1_2", "tls12")) if vers[n]]
    for k, spec in classes.items():
        hits = sorted({c for v in flags if (c := old(ip, port, host, v, "-cipher", spec)[0])})
        f[k] = bool(hits)
        if hits:
            detail[k] = hits
    dh = 0
    for v in flags:
        c, out = old(ip, port, host, v, "-cipher", "kEDH:EXP-EDH-RSA-DES-CBC-SHA")
        if m := re.search(r"Server Temp Key: DH, (\d+) bits", out):
            dh = min(dh or 9999, int(m[1]))
        elif "dh key too small" in out:
            dh = min(dh or 9999, 1023)
    detail["dh"] = dh
    f["weak_dh"] = 0 < dh < 2048
    pems = chain(ip, port, host)
    if not pems:
        return None, detail
    # A server may have a second certificate for ECDSA or RSA clients.
    all_ = {}
    for auth in ("ECDSA", "RSA"):
        out = run(NEW, "s_client", "-connect", f"{ip}:{port}", "-servername", host, "-showcerts", "-tls1_2", "-cipher", f"ECDHE-{auth}-AES128-GCM-SHA256:@SECLEVEL=0")
        p = re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", out, re.S)
        if p:
            all_[p[0]] = p
    if len(all_) > 1:
        detail["certificates"] = len(all_)
        both = [leaf_faults(ip, port, host, p, detail) for p in all_.values()]
        f.update({k: any(b[k] for b in both) for k in both[0]})
    else:
        f.update(leaf_faults(ip, port, host, pems, detail))
    return f, detail


def leaf_faults(ip, port, host, pems, detail):
    f = {}
    certs = [info(p) for p in pems]
    leaf = certs[0]
    f["expired"], f["not_yet_valid"] = NOW > leaf["end"], NOW < leaf["start"]
    left, life = (leaf["end"] - NOW).total_seconds() / 86400, (leaf["end"] - leaf["start"]).total_seconds() / 86400
    f["renew_now"] = 0 < left < 7 and life > 21 and not f["not_yet_valid"]
    f["wrong_host"] = not any(covers(n, host) for n in leaf["names"])
    f["self_signed"] = leaf["issuer"] == leaf["subject"]
    with open(f"/tmp/{ip}-{port}-{host}.pem", "w") as h:
        h.write("\n".join(pems))
    with open(f"/tmp/{ip}-{port}-{host}.leaf", "w") as h:
        h.write(pems[0])
    v = run(NEW, "verify", "-auth_level", "0", "-purpose", "sslserver", "-CAfile", "/srv/ca.pem", "-untrusted", f"/tmp/{ip}-{port}-{host}.pem", f"/tmp/{ip}-{port}-{host}.leaf")
    errs = [(int(a), int(b)) for a, b in re.findall(r"error (\d+) at (\d+) depth", v)]
    detail["verify"] = sorted({f"{a}@{b}" for a, b in errs})
    # 9 and 10 are the dates: on the leaf they have a class of their own.
    f["not_trusted"] = not f["self_signed"] and any(not (a in (9, 10) and b == 0) for a, b in errs)
    sent = [c for c in certs if c["issuer"] != c["subject"]]
    f["weak_signature"] = any(re.match(r"(?i)(sha1|md5|ecdsa-with-sha1)", c["sig"]) for c in sent)
    f["weak_key"] = any(c["rsa"] and c["bits"] < 2048 for c in certs)
    detail["leaf"] = dict(sig=leaf["sig"], bits=leaf["bits"], days=round(left, 1), life=round(life), names=len(leaf["names"]), sent=len(certs))
    return f


def web(ip, port, host):
    """(status, headers) of https://host:port/ and of http://host/."""
    def get(url, p):
        # The old curl build does not matter: OpenSSL 3.5 with level 0 reads all but SSL 3 and export.
        out = run("curl", "-sk", "-o", "/dev/null", "-D", "-", "--max-time", "8", "--tlsv1.0", "--ciphers", "ALL:COMPLEMENTOFALL:@SECLEVEL=0", "--resolve", f"{host}:{p}:{ip}", url)
        m = re.match(r"HTTP/\S+ (\d+)", out)
        return (int(m[1]) if m else 0), [(k.lower(), v.strip()) for k, v in re.findall(r"^([\w-]+): ?(.*?)\r?$", out, re.M)]
    return get(f"https://{host}:{port}/", port), get(f"http://{host}/", 80)


def stays_plain(ip, host, status, to):
    """http:// ends with a page over HTTP."""
    for _ in range(5):
        if 200 <= status < 300:
            return True
        if not to.startswith("http://" + host + "/"):
            return False
        out = run("curl", "-s", "-o", "/dev/null", "-D", "-", "--max-time", "8", "--resolve", f"{host}:80:{ip}", to)
        m, l = re.match(r"HTTP/\S+ (\d+)", out), re.search(r"(?im)^location: ?(\S+)", out)
        status, to = int(m[1]) if m else 0, l[1] if l else ""
    return False


def measure(job):
    host, port, ips = job
    faults, detail = {}, {}
    for ip in ips:
        f, d = server(ip, port, host)
        detail[ip] = d
        if f is None:
            return dict(host=host, port=port, error="no certificate", detail=detail)
        (st, h), (pst, ph) = web(ip, port, host)
        d["https"], d["http"] = st, pst
        sts = [v for k, v in h if k == "strict-transport-security"]
        d["sts"] = sts
        # RFC 6797 8.1: only the first header counts; max-age is required.
        m = re.search(r'(?:^|;)\s*max-age\s*=\s*"?(\d+)"?\s*(?:;|$)', sts[0], re.I) if sts else None
        f["no_hsts"] = not (m and int(m[1]) > 0) if st else None
        loc = dict(ph).get("location", "")
        f["no_redirect"] = stays_plain(ip, host, pst, loc) if port == 443 else None
        f["downgrade"] = 300 <= st < 400 and dict(h).get("location", "").startswith("http://") if st else None
        d["to"] = loc
        for k, v in f.items():
            faults[k] = None if v is None and k not in faults else bool(faults.get(k)) or bool(v)
    return dict(host=host, port=port, faults={k: faults.get(k) for k in CLASSES}, detail=detail)


def jobs():
    where = {}
    for line in open("/srv/hosts"):
        ip, h = line.split()
        where.setdefault(h, []).append(ip)
    for h, ips in where.items():
        port = 443
        if h.endswith("badssl.example"):
            import glob
            for f in glob.glob("/var/www/badssl/_site/domains*/*/*.conf"):
                t = open(f).read()
                if re.search(r"server_name\s+" + re.escape(h) + ";", t) and (m := re.search(r"listen 10\.77\.1\.1:(1\d\d\d)", t)):
                    port = int(m[1])
        yield h, port, ips


if __name__ == "__main__":
    want = {c["host"]: c for c in CASES}
    with concurrent.futures.ThreadPoolExecutor(4) as ex:
        res = list(ex.map(measure, [j for j in jobs() if len(sys.argv) < 2 or sys.argv[1] in j[0]]))
    for r in res:
        if (c := want.get(r["host"])) and "faults" in r:
            got = sorted(k for k, v in r["faults"].items() if v and k not in c["ignore"])
            r["ignore"] = c["ignore"]
            if got != c["faults"]:
                print("DIFFERENT", r["host"], "intended", c["faults"], "measured", got, r["detail"], file=sys.stderr)
    json.dump(res, sys.stdout, indent=1, default=str)
