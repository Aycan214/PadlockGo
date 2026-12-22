"""Turns every tool's raw output into the same fault classes and scores it.

  flagged  the tool calls it a problem (its own severity, colour, grade, flag)
  shown    the fact is in the output, judged or not

python score.py SET [--detail TOOL]"""
import collections, datetime, json, re, sys
import xml.etree.ElementTree as ET
from hosts import HERE, holdout, load, short, raw

ALL = "expired not_yet_valid renew_now wrong_host self_signed not_trusted weak_signature weak_key sslv2 sslv3 tls10 tls11 null anon export rc4 des_3des weak_dh static_rsa no_hsts no_redirect downgrade no_starttls".split()
VERSION = {"SSL 2.0": "sslv2", "SSL 3.0": "sslv3", "TLS 1.0": "tls10", "TLS 1.1": "tls11"}


def cipher(name):
    """The fault classes of a cipher suite, from its IANA or OpenSSL name."""
    n, out = name.strip(), set()
    if "NULL" in n:
        out.add("null")
    if "_anon_" in n.lower() or re.search(r"\b(ADH|AECDH)\b", n):
        out.add("anon")
    if "EXPORT" in n or n.startswith("EXP"):
        out.add("export")
    if "RC4" in n:
        out.add("rc4")
    if re.search(r"(?<!A)DES", n):
        out.add("des_3des")
    if n.startswith("TLS_"):
        if n.startswith("TLS_RSA_"):
            out.add("static_rsa")
    elif not re.match(r"(ECDHE|DHE|EDH|ADH|AECDH|ECDH|DH|PSK|SRP|EXP-EDH|EXP-ADH|TLS13|SSL2)", n) and re.match(r"(AES|DES|RC4|CAMELLIA|SEED|IDEA|NULL|EXP|ARIA)", n):
        out.add("static_rsa")
    return out


def names(text):
    return re.findall(r"\b(?:TLS|SSL)_[A-Za-z0-9_]+", text)


# --- one reader per tool: returns (flagged, shown) or None if unreadable ----

def padlockgo(f):
    r = json.loads(f("out"))
    fl, sh = set(), set()
    for e in r["endpoints"]:
        for v in e.get("versions") or []:
            sh |= {VERSION[v]} & set(ALL) if v in VERSION else set()
        for c in names(json.dumps(e)):
            sh |= cipher(c)
    simple = {"cert.expired": "expired", "cert.not-yet-valid": "not_yet_valid", "renewal.expires-soon": "renew_now", "renewal.overdue": "renew_now", "cert.name-mismatch": "wrong_host", "cert.no-san": "wrong_host", "cert.self-signed": "self_signed",
              "trust.untrusted": "not_trusted", "trust.incomplete-chain": "not_trusted", "trust.expired-intermediate": "not_trusted", "trust.browser-rejects": "not_trusted", "cert.no-server-auth": "not_trusted", "cert.weak-key": "weak_key", "cert.weak-signature": "weak_signature",
              "protocol.sslv3": "sslv3", "protocol.sslv2": "sslv2", "cipher.3des": "des_3des", "cipher.weak-dh": "weak_dh", "cipher.static-rsa": "static_rsa",
              "https.hsts-missing": "no_hsts", "https.hsts-invalid": "no_hsts", "https.no-redirect": "no_redirect", "https.insecure-hop": "downgrade", "protocol.no-starttls": "no_starttls"}
    for x in r["findings"]:
        if x["severity"] == "info":
            sh |= {simple[x["rule_id"]]} if x["rule_id"] in simple else set()
            continue
        if x["rule_id"] in simple:
            fl.add(simple[x["rule_id"]])
        text = json.dumps(x)
        if x["rule_id"] == "cipher.unsafe-dh" and x["severity"] == "high":
            fl.add("weak_dh")  # not a prime
        if x["rule_id"] == "https.hsts-short" and "max-age=0 " in text:
            fl.add("no_hsts")
        if x["rule_id"] == "fleet.inconsistent" and (m := re.search(r"does not work \(valid until (\d+ \w+ \d+)", text)) and datetime.datetime.strptime(m[1], "%d %b %Y") < datetime.datetime.now():
            fl.add("expired")
        if x["rule_id"] == "fleet.inconsistent" and "does not work" in text:  # wording since 0c08d71
            fl |= {"wrong_host"} if "another name" in text else {"expired"} if "expired on" in text else set()
        if x["rule_id"] in ("protocol.legacy-tls", "protocol.legacy-only"):
            ev = str(x.get("evidence") or text)
            fl |= {c for n, c in VERSION.items() if n in ev}
        if x["rule_id"] == "cipher.broken":
            for c in names(text):
                fl |= cipher(c) - {"static_rsa"}
    return fl, sh | fl


def testssl(f):
    rows = json.loads(f("data"))
    if not any(x["id"].startswith("cert_") for x in rows):
        return None
    fl, sh = set(), set()
    ids = {"SSLv2": "sslv2", "SSLv3": "sslv3", "TLS1": "tls10", "TLS1_1": "tls11", "cipherlist_NULL": "null", "cipherlist_aNULL": "anon", "cipherlist_EXPORT": "export", "RC4": "rc4", "SWEET32": "des_3des", "cipherlist_3DES_IDEA": "des_3des",
           "DH_groups": "weak_dh", "LOGJAM": "weak_dh", "LOGJAM-common_primes": "weak_dh", "cert_keySize": "weak_key", "cert_signatureAlgorithm": "weak_signature", "HSTS": "no_hsts", "HSTS_time": "no_hsts", "insecure_redirect": "downgrade", "FS": "static_rsa"}
    for x in rows:
        i, bad, t = re.sub(r" <.*", "", x["id"]), x["severity"] in ("LOW", "MEDIUM", "HIGH", "CRITICAL"), x["finding"]
        if x["id"].endswith("_wildcard"):
            continue  # "trust is via wildcard" is a remark, the name fits
        if i == "cipherlist_STRONG_NOFS" and t == "offered":
            sh.add("static_rsa")
        if i in ("SSLv2", "SSLv3", "TLS1", "TLS1_1") and ("not offered" in t or "rather than" in t):
            continue  # "not offered, and downgraded to SSL" is about the way it says no
        if i in ids:
            if bad:
                fl.add(ids[i])
        elif i == "cipherlist_LOW" and bad:
            sh |= {"des_3des", "rc4"}
        elif i == "cert_expirationStatus" and bad:
            fl.add("expired" if "expired" in t else "renew_now")
        elif i in ("cert_notBefore", "cert_notAfter") and bad:
            fl.add("not_yet_valid" if "not yet" in t.lower() or i == "cert_notBefore" else "expired" if "expired" in t else "renew_now")
        elif i == "cert_chain_of_trust" and "not yet valid" in t:
            fl.add("not_yet_valid")
        elif i == "cert_chain_of_trust" and bad:
            leaf_over = any(y["id"].startswith("cert_expirationStatus") and "expired" in y["finding"] for y in rows)
            fl.add(("expired" if leaf_over else "not_trusted") if "expired" in t and "chain" not in t else "self_signed" if "self signed" in t and "chain" not in t.replace("self signed CA in chain", "chain") else "not_trusted")
        elif i == "cert_trust" and bad:
            fl.add("wrong_host")
        elif i.startswith("intermediate_cert") and bad:
            fl.add("not_trusted" if "expir" in i.lower() else "weak_signature" if "signature" in i.lower() else "not_trusted")
        for c in names(t):
            sh |= cipher(c)
        if i.startswith("cipher-tls") or i.startswith("cipher_"):
            for c in t.split():
                sh |= cipher(c) if "-" in c or "_" in c else set()
    return fl, sh | fl


def sslyze(f):
    r = json.loads(f("data"))["server_scan_results"]
    if not r or not r[0].get("scan_result"):
        return None
    r, out = r[0]["scan_result"], f("out")
    fl, sh = set(), set()
    for k, v in (("ssl_2_0", "sslv2"), ("ssl_3_0", "sslv3"), ("tls_1_0", "tls10"), ("tls_1_1", "tls11"), ("tls_1_2", ""), ("tls_1_3", "")):
        res = (r[k + "_cipher_suites"] or {}).get("result") or {}
        if res.get("accepted_cipher_suites"):
            sh |= {v} - {""}
            for c in res["accepted_cipher_suites"]:
                if v != "sslv2":
                    sh |= cipher(c["cipher_suite"]["name"])
                e = c.get("ephemeral_key") or {}
                if e.get("type_name") == "DH" and e.get("size", 9999) < 2048:
                    sh.add("weak_dh")
    part = out[out.find("COMPLIANCE AGAINST"):] if "COMPLIANCE AGAINST" in out else ""
    for line in part.splitlines():
        if "* tls_versions" in line:
            fl |= {c for n, c in (("SSLv2", "sslv2"), ("SSLv3", "sslv3"), ("TLSv1.1", "tls11")) if n in line} | ({"tls10"} if re.search(r"TLSv1(?![.\d])|TLSv1\.0", line) else set())
        elif "* ciphers" in line:
            for c in names(line):
                fl |= cipher(c)
        elif "* dh_param_size" in line:
            fl.add("weak_dh")
        elif "* hsts" in line.lower():
            fl.add("no_hsts")
        elif "* certificate_signatures" in line:
            # "sha384 is not on the list" is a rule of the profile, no weakness.
            fl |= {"weak_signature"} if re.search(r"(?i)sha1|md5", line) else set()
        elif "rsa_key_size" in line or "key_size" in line:
            fl.add("weak_key")
        elif "* certificate_hostname_validation" in line:
            fl.add("wrong_host")
    for d in ((r["certificate_info"] or {}).get("result") or {}).get("certificate_deployments", []):
        own = [p for p in d["path_validation_results"] if not p.get("verified_certificate_chain")]
        errs = " ".join(str(p.get("validation_error")) for p in own)
        if own and len(own) == len(d["path_validation_results"]):
            # "?x" counts as caught where x is true and never as a false alarm:
            # the message does not say which date is wrong, and badssl's private
            # CA really breaks RFC 5280 (basicConstraints is not critical).
            if "no matching subjectAltName" in errs or "missing required extension: subjectAltName" in errs or "no subjectAltName" in errs:
                fl.add("wrong_host")
            elif "too weak" in errs or "Forbidden signature algorithm" in errs:
                fl.add("weak_key" if "too weak" in errs else "weak_signature")
            elif "not valid at" in errs:
                fl |= {"?expired", "?not_yet_valid", "?not_trusted"}
            elif "criticality" in errs:
                fl |= {"?not_trusted", "?self_signed"}
            else:
                fl.add("not_trusted")
    if "Certificate does NOT match" in out or re.search(r"Hostname Validation:\s+FAILED", out):
        fl.add("wrong_host")
    if "SHA1 Signature" in out and re.search(r"SHA1.*(INSECURE|WARNING)", out):
        fl.add("weak_signature")
    hs = ((r.get("http_headers") or {}).get("result") or {})
    if hs and not hs.get("strict_transport_security_header"):
        sh.add("no_hsts")
    return fl, sh | fl


COLOUR = re.compile(r"\x1b\[(?:\d;)?(?:3[135]|4[13])m")


def sslscan(f):
    x = ET.fromstring(f("data"))
    t = x.find("ssltest")
    if t is None:
        return None
    fl, sh = set(), set()
    # sslscan judges by colour: red, yellow and red background.
    for line in f("out").splitlines():
        if not COLOUR.search(line):
            continue
        plain = re.sub(r"\x1b\[[\d;]*m", "", line)
        if m := re.match(r"\s*(SSLv2|SSLv3|TLSv1\.0|TLSv1\.1)\s+enabled", plain):
            fl.add({"SSLv2": "sslv2", "SSLv3": "sslv3", "TLSv1.0": "tls10", "TLSv1.1": "tls11"}[m[1]])
        elif m := re.match(r"\s*(?:Preferred|Accepted)\s+(\S+)\s+\S+ bits\s+(\S+)(.*)", plain):
            if m[1] != "SSLv2":
                # Which part of the line is coloured decides what is meant.
                seg = "".join(re.findall(r"\x1b\[(?:\d;)?(?:3[135]|4[13])m(.*?)(?:\x1b\[0m|$)", line))
                if m[2] in seg or m[2].replace("DHE-", "") in seg:
                    fl |= cipher(m[2])
                if (m2 := re.search(r" DHE \x1b\[3[13]m(\d+)", line)) and int(m2[1]) < 2048:
                    fl.add("weak_dh")
        elif "Signature Algorithm" in plain:
            fl.add("weak_signature")
        elif "RSA Key Strength" in plain:
            fl.add("weak_key")
        elif "Not valid after" in plain:
            fl.add("expired")
        elif "Not valid before" in plain:
            fl.add("not_yet_valid")
        elif re.match(r"\s*(Issuer|Subject)\s*:", plain):
            fl.add("self_signed")
    for p in t.findall("protocol"):
        if p.get("enabled") == "1":
            sh |= {{"ssl2": "sslv2", "ssl3": "sslv3", "tls1.0": "tls10", "tls1.1": "tls11"}.get(p.get("type") + p.get("version"), "")} - {""}
    for c in t.findall("cipher"):
        sh |= cipher(c.get("cipher"))
        if int(c.get("dhebits") or 9999) < 2048:
            sh.add("weak_dh")
    return fl, sh | fl


def tlsx(f):
    rows = [json.loads(l) for l in f("out").splitlines() if l.startswith("{")]
    if not any(r.get("probe_status") for r in rows):
        return None
    fl, sh = set(), set()
    for r in rows:
        for k, c in (("expired", "expired"), ("self_signed", "self_signed"), ("mismatched", "wrong_host"), ("untrusted", "not_trusted"), ("revoked", "")):
            if r.get(k) and c:
                fl.add(c)
        sh |= {{"ssl30": "sslv3", "tls10": "tls10", "tls11": "tls11"}.get(v, "") for v in r.get("version_enum") or []} - {""}
        for e in r.get("cipher_enum") or []:
            for kind, cs in (e.get("ciphers") or {}).items():
                for c in cs:
                    (fl if kind in ("weak", "insecure") else sh).update(cipher(c))
    return fl, sh | fl


def tlschecker(f):
    r = json.loads(f("out"))["results"][0]
    if r["outcome"] != "checked":
        return None
    fl, sh = set(), set()
    for x in r["status"]["findings"]:
        i = x if isinstance(x, str) else x.get("id") or x.get("kind") or x.get("finding") or x.get("code") or ""
        m = {"hostname-mismatch": "wrong_host", "self-signed": "self_signed", "untrusted": "not_trusted", "incomplete-chain": "not_trusted", "invalid-chain-signature": "not_trusted", "expiring-intermediate": "not_trusted", "weak-signature": "weak_signature", "weak-key": "weak_key", "expired": "expired", "not-yet-valid": "not_yet_valid",
             "expiring": "renew_now", "expiring-soon": "renew_now", "expires-soon": "renew_now", "weak-key-exchange": "weak_dh"}.get(i)
        if m:
            fl.add(m)
        if "not yet valid" in str(x):
            fl.add("not_yet_valid")
        if i == "misissuance" and "serverAuth" in str(x):
            fl.add("not_trusted")
        if i in ("weak-protocol", "weak-cipher"):
            t = json.dumps(x)
            fl |= {c for n, c in (("SSLv3", "sslv3"), ("TLSv1.1", "tls11")) if n in t} | ({"tls10"} if re.search(r"TLSv1(\.0)?(?![.\d])", t) else set())
            for c in re.findall(r"[A-Z0-9]+(?:-[A-Z0-9]+)+|TLS_\w+", t):
                fl |= cipher(c)
    s = json.dumps(r.get("scan") or {})
    for e in (r.get("scan") or {}).get("protocols", []):
        if e.get("supported"):
            sh |= {{"SSLv3": "sslv3", "TLSv1.0": "tls10", "TLSv1.1": "tls11"}.get(e.get("version"), "")} - {""}
    for c in re.findall(r'"([A-Z0-9]+(?:-[A-Z0-9]+)+|TLS_\w+)"', s):
        sh |= cipher(c)
    return fl, sh | fl


def nmap(f):
    out = f("out")
    if "/tcp open" not in out:
        return None
    fl, sh, ver = set(), set(), None
    if "sslv2:" in out:
        fl.add("sslv2")
    for line in out.splitlines():
        if m := re.match(r"\|\s+(SSLv3|TLSv1\.\d):", line):
            ver = {"SSLv3": "sslv3", "TLSv1.0": "tls10", "TLSv1.1": "tls11"}.get(m[1])
            sh |= {ver} - {None}
        elif m := re.match(r"\|\s+(TLS_\w+).* - ([A-F])\s*$", line):
            sh |= cipher(m[1])
            if m[2] in "CDEF":
                fl |= cipher(m[1]) - {"static_rsa"}
        elif "SSL POODLE information leak" in line:
            fl.add("sslv3")
        elif "Broken cipher RC4" in line:
            fl.add("rc4")
        elif "64-bit block cipher" in line:
            fl.add("des_3des")
        elif "Export key exchange" in line or "Anonymous" in line:
            fl.add("export" if "Export" in line else "anon")
        elif "Insecure certificate signature" in line or "Weak certificate signature" in line:
            fl.add("weak_signature")
        elif "lower strength than certificate key" in line and re.search(r"\(dh (\d+)\)", line) and int(re.search(r"\(dh (\d+)\)", line)[1]) < 2048:
            fl.add("weak_dh")
        elif "WEAK DH GROUP" in line or "EXPORT-GRADE DH GROUP" in line or "Logjam" in line:
            fl.add("weak_dh")
        elif "Insufficient key" in line or "Insecure certificate key" in line:
            fl.add("weak_key")
    if "HSTS not configured" in out:
        sh.add("no_hsts")
    return fl, sh | fl


READ = dict(padlockgo=padlockgo, testssl=testssl, sslyze=sslyze, sslscan=sslscan, tlsx=tlsx, tlschecker=tlschecker, nmap=nmap)
# Fields of the certificate that a tool prints for every server: the reader can
# see the fault there, although the tool does not call it one.
FIELDS = {"nmap": "expired not_yet_valid renew_now wrong_host self_signed weak_signature weak_key", "sslscan": "expired not_yet_valid renew_now wrong_host self_signed weak_signature weak_key",
          "tlsx": "expired not_yet_valid renew_now wrong_host self_signed", "tlschecker": "expired not_yet_valid renew_now wrong_host self_signed weak_signature weak_key",
          "testssl": "expired not_yet_valid renew_now wrong_host self_signed weak_signature weak_key", "sslyze": "expired not_yet_valid renew_now wrong_host self_signed weak_signature weak_key", "padlockgo": "expired not_yet_valid renew_now wrong_host self_signed weak_key"}
CERT = {"expired", "not_yet_valid", "self_signed", "wrong_host", "weak_signature", "weak_key", "renew_now"}


def judge(fl, truth, ignore):
    """(caught, missed, false alarms) for one server."""
    fl = {k for k in fl if k[0] != "?"} | {k[1:] for k in fl if k[0] == "?" and truth.get(k[1:])}
    # A tool may say "untrusted" for a self-signed certificate, or the reverse.
    if truth.get("self_signed") and "not_trusted" in fl:
        fl.add("self_signed")
    if truth.get("not_trusted") and "self_signed" in fl:
        fl.add("not_trusted")
    # An expired or unsuitable certificate also makes the chain fail.
    free = set(ignore)
    if any(truth.get(k) for k in CERT):
        free.add("not_trusted")
    if truth.get("not_trusted"):
        free.add("self_signed")
    if truth.get("expired"):
        free.add("renew_now")
    want = {k for k in ALL if truth.get(k) is True and k not in ignore}
    no = {k for k in ALL if truth.get(k) is False and k not in free}
    return want & fl, want - fl, no & fl


def score(rnd):
    res = {}
    for tool in READ:
        d = raw(rnd, tool)
        if not d.exists():
            continue
        rows = res[tool] = []
        for s, host, port, truth, ignore in load(rnd):
            base = d / f"{host}_{port}"
            if not (d / f"{host}_{port}.meta").exists():
                continue
            meta = json.loads((d / f"{host}_{port}.meta").read_text())
            read = lambda ext: (d / f"{host}_{port}.{ext}").read_text(encoding="utf-8").split("\n--- stderr\n")[0]
            err = None
            try:
                got = READ[tool](read)
            except Exception as e:
                got, err = None, f"{type(e).__name__}: {e}"
            said = (d / f"{host}_{port}.out").read_text(encoding="utf-8")
            if truth.get("no_starttls") and re.search(r"(?i)not (appear to )?support STARTTLS|STARTTLS.{0,40}not (offered|supported)|doesn't (support|offer) STARTTLS|No STARTTLS", said):
                got = {"no_starttls"}, {"no_starttls"}
            fl, sh = got or (set(), set())
            if truth.get("not_trusted") and not truth.get("not_yet_valid"):  # "the chain is not yet valid" is the right answer for a CA from the future
                fl, sh = ({"not_trusted" if k == "not_yet_valid" else k for k in x} for x in (fl, sh))
            if got is not None:
                sh = sh | {k for k in FIELDS[tool].split() if truth.get(k)}
            rows.append(dict(set=s, host=host, hold=s in "AB" and holdout(host), read=got is not None, err=err, seconds=meta["seconds"], code=meta["code"], flag=judge(fl, truth, ignore), show=judge(sh, truth, ignore)))
    return res


def line(rows, key="flag"):
    tp, fn, fp = (sum(len(r[key][i]) for r in rows) for i in range(3))
    return tp, fn, fp, (2 * tp / (2 * tp + fn + fp) if tp else 0)


if __name__ == "__main__":
    rnd, detail = sys.argv[1], sys.argv[3] if "--detail" in sys.argv else None
    res = score(rnd)
    if "--classes" in sys.argv:  # development and held out together, for the report
        print("| Fault | cases | " + " | ".join(res) + " |\n| :--- | ---: |" + " ---: |" * len(res))
        for k in ALL:
            n = sum(k in r["flag"][0] | r["flag"][1] for r in res["padlockgo"])
            if n:
                print(f"| {k} | {n} | " + " | ".join(str(sum(k in r["flag"][0] for r in rows)) + (f" (+{f} false)" if (f := sum(k in r["flag"][2] for r in rows)) else "") for rows in res.values()) + " |")
        sys.exit()
    if detail:
        for r in res[detail]:
            if not r["hold"] and (r["flag"][1] or r["flag"][2] or not r["read"]):
                print(r["set"], short(r["host"]), "missed", sorted(r["flag"][1]), "false", sorted(r["flag"][2]), "" if r["read"] else f"UNREAD {r['err'] or ''} code {r['code']}")
        sys.exit()
    for title, pick in (("development", lambda r: not r["hold"]), ("held out", lambda r: r["hold"]), ("all", lambda r: True)):
        print(f"\n{title:12} servers caught missed false   F1  | shown | unread  median s")
        for tool, rows in res.items():
            rows = [r for r in rows if pick(r)]
            if not rows:
                continue
            tp, fn, fp, f1 = line(rows)
            sec = sorted(r["seconds"] for r in rows)
            print(f"{tool:12} {len(rows):6} {tp:6} {fn:6} {fp:5} {f1:6.2f} | {line(rows, 'show')[0]:5} | {sum(not r['read'] for r in rows):5} {sec[len(sec) // 2]:8.1f}")
