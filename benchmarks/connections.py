"""Connections and time per tool on healthy servers, one after the other.
The container's own counter (PassiveOpens) counts accepted connections."""
import json, sys, time
import run

HOSTS = ["modern.bench.example", "old-library.bench.example", "mozilla-intermediate.badssl.example"]


def opens():
    a, b = [l.split() for l in run.sh("docker", "exec", run.SERVER, "grep", "^Tcp:", "/proc/net/snmp").stdout.splitlines()]
    return int(dict(zip(a[1:], b[1:]))["PassiveOpens"])


out = {}
for tool in sys.argv[1:] or run.TOOLS:
    box = run.start(tool)
    for i, h in enumerate(HOSTS):
        args = [a.format(host=h, port=443, n=f"c{i}", url=f"https://{h}:443") for a in run.TOOLS[tool][1]]
        n, t = opens(), time.time()
        run.sh("docker", "exec", box, *args, timeout=900)
        took = time.time() - t
        time.sleep(1)
        out.setdefault(tool, {})[h] = dict(connections=opens() - n, seconds=round(took, 1))
    run.sh("docker", "rm", "-f", box)
    print(tool, out[tool], flush=True)
f = run.HERE / "raw/connections.json"
f.write_text(json.dumps({**(json.loads(f.read_text()) if f.exists() else {}), **out}, indent=1))
