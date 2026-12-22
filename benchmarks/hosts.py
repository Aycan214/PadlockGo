"""Which servers are scored, and the hold-out set. Fixed before the first run."""
import hashlib, json, pathlib
HERE = pathlib.Path(__file__).parent

# Set A hosts that only differ in what the page shows, or that no current
# client can open (10000-sans, ssl-v2 without a cipher, reversed-chain: the
# server presents the CA certificate as its own).
A_SKIP = {"10000-sans", "ssl-v2", "reversed-chain", "http-credit-card", "http-dynamic-login", "http-login", "http-password", "http-textarea", "mixed", "mixed-favicon", "mixed-form", "mixed-script", "very", "lock-title", "spoofed-favicon", "spoof", "upgrade", "www", "ev", "xn--n1aae7f7o", "badssl.example",
          "long-extended-subdomain-name-containing-many-letters-and-dashes", "longextendedsubdomainnamewithoutdashesinordertotestwordwrapping",
          # The fault is a fact about the public internet that a private copy cannot have.
          "revoked", "no-sct", "invalid-expected-sct", "known-interception", "blocked-interception", "pinning-test", "extended-validation"}


def raw(rnd, tool):
    """Folder of a tool's raw output."""
    return HERE / "raw" / rnd / tool


def short(h):
    return h.replace(".bench.example", "").replace(".badssl.example", "")


def holdout(h):
    return int(hashlib.sha256(short(h).encode()).hexdigest(), 16) % 3 == 0


def load(rnd=""):
    """[(set, host, port, faults, ignore)]"""
    if rnd.startswith("public"):
        return [("C", r["host"], r["port"], r["faults"], []) for r in json.loads((HERE / "raw/truth-public.json").read_text())]
    if rnd.startswith("mail"):
        return [("E", r["host"], r["port"], r["faults"], []) for r in json.loads((HERE / "raw/truth-mail.json").read_text())]
    if rnd.startswith("latest"):
        return [("G", r["host"], r["port"], r["faults"], []) for r in json.loads((HERE / "raw/truth-latest.json").read_text())]
    if rnd.startswith("fresh"):
        return [("F", r["host"], r["port"], r["faults"], []) for r in json.loads((HERE / "raw/truth-fresh.json").read_text())]
    if rnd.startswith("unseen"):
        return [("D", r["host"], r["port"], r["faults"], []) for r in json.loads((HERE / "raw/truth-unseen.json").read_text())]
    out = []
    for r in json.loads((HERE / "raw/truth-bench.json").read_text()):
        out.append(("B", r["host"], r["port"], r["faults"], r.get("ignore", [])))
    a = [r for r in json.loads((HERE / "raw/truth-badssl.json").read_text()) if short(r["host"]) not in A_SKIP]
    base = next(r["faults"] for r in a if short(r["host"]) == "sha256")
    for r in a:
        # The faults of badssl's common settings are scored once, on sha256.
        same = [] if short(r["host"]) == "sha256" else [k for k, v in r["faults"].items() if v and base[k]]
        out.append(("A", r["host"], r["port"], r["faults"], same))
    return out


if __name__ == "__main__":
    for s in "AB":
        x = [h for h in load() if h[0] == s]
        print(s, len(x), "servers,", sum(holdout(h[1]) for h in x), "held out;", sum(v is True and k not in h[4] for h in x for k, v in h[3].items()), "faults,", sum(v is False and k not in h[4] for h in x for k, v in h[3].items()), "healthy points")
