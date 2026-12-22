"""What OpenSSL itself finds on the servers of set E."""
import json, re, socket, ssl, subprocess, datetime

NOW = datetime.datetime.now(datetime.timezone.utc)


def s_client(h, *a):
    r = subprocess.run(["openssl", "s_client", "-connect", f"{h['ip']}:{h['port']}", "-starttls", h["proto"], "-servername", h["host"], *(["-xmpphost", h["host"]] if "xmpp" in h["proto"] else []), "-showcerts", *a], input="", capture_output=True, text=True, errors="replace", timeout=20)
    return r.stdout + r.stderr


def rdp(h, version=None, ciphers="ALL:@SECLEVEL=0"):
    """s_client has no RDP; Python's ssl module is OpenSSL as well."""
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); c.check_hostname, c.verify_mode = False, ssl.CERT_NONE
    c.set_ciphers(ciphers)
    if version:
        c.minimum_version = c.maximum_version = version
    s = socket.create_connection((h["ip"], h["port"]), 10)
    s.sendall(bytes([3, 0, 0, 19, 14, 0xE0, 0, 0, 0, 0, 0, 1, 0, 8, 0, 1, 0, 0, 0]))
    answer = s.recv(19)
    if len(answer) < 19 or answer[11] != 2:
        return ""
    try:
        with c.wrap_socket(s, server_hostname=h["host"]) as t:
            return ssl.DER_cert_to_PEM_cert(t.getpeercert(True)) + "\nCipher is x"
    except ssl.SSLError as e:
        return str(e)


def when(pem, which):
    out = subprocess.run(["openssl", "x509", "-noout", which], input=pem, capture_output=True, text=True).stdout
    return datetime.datetime.strptime(out.strip().split("=", 1)[1], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=datetime.timezone.utc)


out = []
for h in json.load(open("/srv/hosts.json")):
    f, d = {}, {}
    ask = (lambda *a: rdp(h)) if h["proto"] == "rdp" else (lambda *a: s_client(h, *a))
    text = ask()
    pems = re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", text, re.S)
    if not pems:
        f = dict(no_starttls=bool(re.search(r"(?i)didn't found|STARTTLS not supported|not found starttls|Didn't find", text)))
        d = dict(openssl=text[-300:])
    else:
        left, life = (when(pems[0], "-enddate") - NOW).total_seconds() / 86400, (when(pems[0], "-enddate") - when(pems[0], "-startdate")).days
        open("/tmp/l.pem", "w").write(pems[0]); open("/tmp/c.pem", "w").write("\n".join(pems) if len(pems) > 1 else open("/srv/pki/inter.crt").read())
        v = lambda *a: subprocess.run(["openssl", "verify", "-CAfile", "/srv/ca.pem", "-untrusted", "/tmp/c.pem", *a, "/tmp/l.pem"], capture_output=True, text=True)
        chain = v("-no_check_time")
        selfs = "self-signed certificate" in chain.stderr and "in certificate chain" not in chain.stderr
        f = dict(expired=left < 0, renew_now=0 < left < 7 and life > 21, wrong_host="does match" not in subprocess.run(["openssl", "x509", "-noout", "-checkhost", h["host"]], input=pems[0], capture_output=True, text=True).stdout,
                 self_signed=selfs, not_trusted=chain.returncode != 0 and not selfs, no_starttls=False)
        d = dict(days=round(left, 1), verify=chain.stderr[-200:])
        if h["proto"] != "rdp":
            yes = lambda *a: not re.search(r"Cipher is \(NONE\)|no peer certificate.*Cipher is \(NONE\)", s_client(h, *a), re.S)
            f["tls10"], f["tls11"] = yes("-tls1", "-cipher", "ALL:@SECLEVEL=0"), yes("-tls1_1", "-cipher", "ALL:@SECLEVEL=0")
            f["static_rsa"] = yes("-tls1_2", "-cipher", "kRSA:@SECLEVEL=0")
            f["anon"] = yes("-tls1_2", "-cipher", "aNULL:@SECLEVEL=0")
            groups = [int(b) for c in ("ADH-AES128-GCM-SHA256", "ADH", "DHE-RSA-AES128-GCM-SHA256", "DHE") for b in re.findall(r"Temp Key: DH, (\d+)", s_client(h, "-tls1_2", "-cipher", c + ":@SECLEVEL=0"))]
            f["weak_dh"] = any(b < 2048 for b in groups)
            f["null"] = yes("-tls1_2", "-cipher", "eNULL:@SECLEVEL=0")
        else:
            f["tls10"], f["tls11"] = "Cipher is x" in rdp(h, ssl.TLSVersion.TLSv1), "Cipher is x" in rdp(h, ssl.TLSVersion.TLSv1_1)
            f["static_rsa"] = "Cipher is x" in rdp(h, ssl.TLSVersion.TLSv1_2, "kRSA:@SECLEVEL=0")
    got = sorted(k for k, x in f.items() if x)
    if got != h["faults"]:
        import sys
        print("DIFFERENT", h["host"], "intended", h["faults"], "measured", got, d, file=sys.stderr)
    out.append(dict(host=h["host"], port=h["port"], proto=h["proto"], faults=f, detail=d))
print(json.dumps(out, indent=1))
