"""Runs the tools against the servers that run.sh started: python run.py SET TOOL... [--only TEXT]
Raw output goes to raw/SET/TOOL/. What is there already is not run again."""
import concurrent.futures, json, pathlib, subprocess, sys, time, shutil
from hosts import load, HERE

SERVER = "padlockgo-bench"
TOOLS = {
    # image, entry in the container, arguments, hosts at a time
    "padlockgo": ("debian:trixie-slim", ["/w/padlockgo", "check", "{url}", "--no-discover", "--offline", "--ca-file", "/w/ca.pem", "--output-format", "json", "--output-file", "-"], 3),
    "testssl": ("padlockgo-rival-testssl", ["/testssl/testssl.sh", "--quiet", "--color", "0", "--warnings", "batch", "--add-ca", "/w/ca.pem", "--jsonfile", "/tmp/{n}.json", "{host}:{port}"], 3),
    "sslyze": ("nablac0d3/sslyze:7.0.1", ["sslyze", "--certinfo_ca_file", "/w/ca.pem", "--tls_config", "intermediate", "--certinfo", "--sslv2", "--sslv3", "--tlsv1", "--tlsv1_1", "--tlsv1_2", "--tlsv1_3", "--http_headers", "--compression", "--reneg", "--heartbleed", "--robot", "--openssl_ccs", "--fallback", "--supported_groups", "--ems", "--json_out", "/tmp/{n}.json", "{host}:{port}"], 2),
    "sslscan": ("padlockgo-rival-sslscan", ["sslscan", "--show-certificate", "--xml=/tmp/{n}.json", "{host}:{port}"], 3),
    "tlsx": ("projectdiscovery/tlsx:v1.5.0", ["tlsx", "-u", "{host}:{port}", "-json", "-silent", "-duc", "-scan-all-ips", "-version-enum", "-cipher-enum", "-expired", "-self-signed", "-mismatched", "-untrusted"], 3),
    "tlschecker": ("padlockgo-rival-tlschecker", ["tlschecker", "--no-dashboard", "--scan", "-o", "json", "{host}:{port}"], 3),
    "nmap": ("padlockgo-rival-nmap", ["nmap", "-Pn", "-p", "{port}", "--script", "ssl-enum-ciphers,ssl-cert,ssl-dh-params,sslv2,ssl-poodle,http-security-headers", "-oX", "/tmp/{n}.json", "{host}"], 3),
}


PROTO = {}
ADDRESSES = {}  # of the servers that have more than one


def sh(*a, **k):
    return subprocess.run(a, capture_output=True, text=True, encoding="utf-8", errors="replace", **k)


def start(tool):
    name = f"padlockgo-run-{tool}"
    sh("docker", "rm", "-f", name)
    r = sh("docker", "run", "-d", "--name", name, "--label", "padlockgo=test", "--cpus", "3", "--network", f"container:{SERVER}", "-v", f"{HERE / 'work' / SERVER}:/w:ro",
           "-e", "SSL_CERT_FILE=/w/ca.pem", "--entrypoint", "sleep", TOOLS[tool][0], "infinity")
    if r.returncode:
        sys.exit(r.stderr)
    return name


def one(box, out, tool, host, port, i):
    done = out / f"{host}_{port}.meta"
    if done.exists():
        return
    if tool == "testssl" and host in ADDRESSES:
        # It reads /etc/hosts itself and gives up on a name with two lines there;
        # with DNS it would check both addresses.
        found, took = [], 0
        for k, ip in enumerate(ADDRESSES[host]):
            t, f = time.time(), f"/tmp/{tool}{i}-{k}.json"
            r = sh("docker", "exec", box, *(x.format(host=host, port=port, n=f"{tool}{i}-{k}") for x in [TOOLS[tool][1][0], "--ip", ip, *TOOLS[tool][1][1:]]), timeout=900)
            found += json.loads(sh("docker", "exec", box, "cat", f).stdout)
            took += time.time() - t
        (out / f"{host}_{port}.out").write_text(r.stdout, encoding="utf-8")
        (out / f"{host}_{port}.data").write_text(json.dumps(found), encoding="utf-8")
        done.write_text(json.dumps(dict(code=r.returncode, seconds=round(took, 2))))
        return
    n = f"{tool}{i}"
    p = PROTO.get((host, port), "")
    args = [a.format(host=host, port=port, n=n, url=f"https://{host}:{port}", proto=p, sslyze=p.replace("-", "_"), sslscan={"postgres": "psql", "xmpp-server": "xmpp"}.get(p, p)) for a in TOOLS[tool][1]]
    t = time.time()
    try:
        r = sh("docker", "exec", box, *args, timeout=900)
        code, so, se = r.returncode, r.stdout, r.stderr
    except subprocess.TimeoutExpired:
        code, so, se = "timeout", "", ""
    took = time.time() - t
    (out / f"{host}_{port}.out").write_text(so + ("\n--- stderr\n" + se if se.strip() else ""), encoding="utf-8")
    if any("/tmp/{n}.json" in a for a in TOOLS[tool][1]):
        (out / f"{host}_{port}.data").write_text(sh("docker", "exec", box, "cat", f"/tmp/{n}.json").stdout, encoding="utf-8")
    done.write_text(json.dumps(dict(code=code, seconds=round(took, 2))))


if __name__ == "__main__":
    a = sys.argv[1:]
    only = a.pop(a.index("--only") + 1) if "--only" in a else ""
    a = [x for x in a if x != "--only"]
    if a[0].startswith("unseen"):
        SERVER = "padlockgo-unseen"
    if a[0].startswith("latest"):
        SERVER = "padlockgo-latest"
    if a[0].startswith("fresh"):
        SERVER = "padlockgo-fresh"
    if a[0].startswith("mail"):  # set E; tlsx and tlschecker have no STARTTLS
        SERVER = "padlockgo-mail"
        PROTO = {(r["host"], r["port"]): r["proto"] for r in json.loads((HERE / "raw/truth-mail.json").read_text())}
        c = TOOLS["padlockgo"]
        TOOLS["padlockgo"] = (c[0], ["{proto}://{host}:{port}" if x == "{url}" else x for x in c[1]], c[2])
        for t, extra in (("testssl", ["-t", "{proto}"]), ("sslyze", ["--starttls", "{sslyze}"]), ("sslscan", ["--starttls-{sslscan}"])):
            c = TOOLS[t]
            TOOLS[t] = (c[0], [c[1][0], *extra, *(x for x in c[1][1:] if x not in ("--http_headers",))], c[2])
        TOOLS["nmap"] = (TOOLS["nmap"][0], [x for x in TOOLS["nmap"][1]], TOOLS["nmap"][2])
    (HERE / "work" / SERVER).mkdir(parents=True, exist_ok=True)  # each server container has its own CA
    shutil.copy(HERE / "work/padlockgo", HERE / "work" / SERVER / "padlockgo")
    (HERE / "work" / SERVER / "ca.pem").write_text(sh("docker", "exec", SERVER, "cat", "/srv/ca.pem").stdout, newline="\n")
    for f in {"own": ["bench", "badssl"]}.get(a[0], [a[0]]):
        ADDRESSES.update({r["host"]: list(r["detail"]) for r in json.loads((HERE / f"raw/truth-{f}.json").read_text()) if len(r.get("detail") or {}) > 1 and a[0] != "mail"})
    for tool in a[1:]:
        box, out = start(tool), HERE / "raw" / a[0] / tool
        out.mkdir(parents=True, exist_ok=True)
        jobs = [(h, p) for _, h, p, _, _ in load(a[0]) if only in h]
        t = time.time()
        with concurrent.futures.ThreadPoolExecutor(TOOLS[tool][2]) as ex:
            list(ex.map(lambda j: one(box, out, tool, *j[1], j[0]), enumerate(jobs)))
        sh("docker", "rm", "-f", box)
        print(tool, len(jobs), "servers", round(time.time() - t), "s", flush=True)
