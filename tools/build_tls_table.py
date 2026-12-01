#!/usr/bin/env python3
"""Build the TLS client fingerprint table and its documentation page from the lab recordings.

    python3 tools/build_tls_table.py            # write lab/tls-fingerprints/fingerprints.csv and docs/tls-client-fingerprints.md
    python3 tools/build_tls_table.py --check    # fail if either file is out of date

Input is lab/tls-fingerprints/captures.jsonl, written by lab/tls-fingerprints/capture.py. JA3 and JA4 are computed
again here from the recorded bytes. The Suricata column is found by running each rule's own match, taken from
behaviors/suricata/tls-clients.rules, over the JA3 string, so the table cannot drift from the rules.
"""
import argparse
import csv
import io
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LAB = ROOT / "lab" / "tls-fingerprints"
sys.path.insert(0, str(LAB))
import ja  # noqa: E402

RULES = ROOT / "behaviors" / "suricata" / "tls-clients.rules"
CSV_OUT = LAB / "fingerprints.csv"
DOC_OUT = ROOT / "docs" / "tls-client-fingerprints.md"
COLUMNS = ["stack", "client", "client_versions", "runtime", "tls_library", "alpn", "user_agent", "ja4", "ja3", "suricata_sid", "connections", "recorded"]


def version_key(v):
    return [int(x) if x.isdigit() else x for x in re.split(r"[.\-]", v)]


def versions(values):
    return ", ".join(sorted(set(values), key=version_key))


def rule_matchers():
    """(sid, stack name, compiled match) for the once-an-hour rules; the burst rules repeat the same match."""
    out = []
    for line in RULES.read_text(encoding="utf-8").splitlines():
        m = re.search(r'msg:"TD Scripted TLS client on a web server, ([^"]+)";.*?content:"([^"]+)"; startswith;.*?(?:pcre:"/\^(.+?)/R";)?\s*threshold.*?sid:(\d+);', line)
        if m:
            out.append((int(m.group(4)), m.group(1), re.compile(re.escape(m.group(2)) + (m.group(3) or ""))))
    return out


def describe(row):
    """(stack, client, client versions, runtime) for one recording, from what the lab ran."""
    label, info = row["label"], row["info"]
    if label.startswith("go "):
        return "Go", "net/http", "", "Go " + info["go"][2:]
    if label.startswith("node "):
        mode = label.split()[1]
        return "Node.js", {"https": "https module", "fetch": "fetch (undici)", "axios": "axios"}[mode], info.get("axios", ""), "Node " + info["node"][1:]
    if label.startswith("curl"):
        return "curl", "curl --http1.1" if "--http1.1" in label else "curl", (row.get("user_agent") or "").partition("/")[2], ""
    if label.startswith("chromium"):
        return "Chromium (browser, for contrast)", "new headless mode" if "new headless" in label else "headless shell", info["chromium"], ""
    client = label.split()[1]
    runtime = "Python " + info["python"]
    if client.startswith("curl_cffi"):
        name = "curl_cffi copying Chrome" if client.endswith(":chrome") else "curl_cffi, no browser profile"
        return "Browser impersonation (for contrast)", name, info["curl_cffi"], runtime
    if client == "requests":
        return "Python", "requests on urllib3 " + info["urllib3"].split(".")[0], f"{info['requests']} (urllib3 {info['urllib3']})", runtime
    if client in ("httpx", "httpx-http2"):
        return "Python", "httpx" + (" with http2=True" if client.endswith("http2") else ""), info["httpx"], runtime
    if client in ("openai", "anthropic"):
        http = f"httpx {info['httpx']}" if "httpx" in info else f"httpx2 {info['httpx2']}"
        return "Python", f"{'OpenAI' if client == 'openai' else 'Anthropic'} SDK", f"{info[client]} ({http})", runtime
    return "Python", client, info.get(client, ""), runtime


def table():
    rules = rule_matchers()
    groups = {}
    for line in (LAB / "captures.jsonl").read_text(encoding="utf-8").splitlines():
        row = json.loads(line)
        hello = bytes.fromhex(row["hello"])
        ja3, ja3_text = ja.ja3(hello)
        ja4 = ja.ja4(hello)[0]
        if (ja3, ja4) != (row["ja3"], row["ja4"]):
            sys.exit(f"captures.jsonl: stored fingerprint differs from the recorded bytes for {row['label']}")
        stack, client, client_version, runtime = describe(row)
        sids = [sid for sid, _, rx in rules if rx.match(ja3_text)]
        if len(sids) > 1:
            sys.exit(f"{row['label']}: more than one rule matches: {sids}")
        if row["label"].startswith("python curl_cffi:chrome") or row["label"].startswith("chromium"):
            ja3 = "changes on every connection"    # these clients shuffle the extension order
        ua = row.get("user_agent") or ("none sent" if row["request_read"] else "")
        if not ua.startswith("Mozilla/"):                      # a browser string is kept whole; a library's version is not part of its name
            ua = re.sub(r"(?<=[/ ])\d+(?:\.\d+)+", "<version>", ua)
        key = (stack, client, ja4, ja3)
        g = groups.setdefault(key, dict(stack=stack, client=client, ja4=ja4, ja3=ja3, suricata_sid=str(sids[0]) if sids else "", versions=[], runtime=[], tls=[],
                                        alpn=",".join(row["alpn_offered"]) or "none", ua=set(), connections=0, recorded=set(), cipher=ja3_text.split(",")[1]))
        g["versions"].append(client_version)
        g["runtime"].append(runtime)
        g["tls"].append(row["info"]["tls_library"].strip())
        g["ua"].add(ua)
        g["connections"] += row["connections"]
        g["recorded"].add(row["recorded"])
    order = ["Python", "Go", "Node.js", "curl", "Browser impersonation (for contrast)", "Chromium (browser, for contrast)"]
    rows = []
    for g in sorted(groups.values(), key=lambda g: (order.index(g["stack"]), g["client"], g["ja4"], g["ja3"])):
        kinds = {t.split()[0] for t in g["tls"]}
        tls = versions(g["tls"]) if len(kinds) > 1 or not g["tls"][0].startswith("OpenSSL") else "OpenSSL " + versions(t.split(" ", 1)[1] for t in g["tls"])
        runtime = [r for r in g["runtime"] if r]
        rows.append(dict(stack=g["stack"], client=g["client"], client_versions=versions(v for v in g["versions"] if v),
                         runtime=(runtime[0].split()[0] + " " + versions(r.split(" ", 1)[1] for r in runtime)) if runtime else "",
                         tls_library=re.sub(r"Go crypto/tls go[\d.]+(, )?", "", tls) or "Go crypto/tls", alpn=g["alpn"], user_agent=" | ".join(sorted(u for u in g["ua"] if u)) or "handshake not completed",
                         ja4=g["ja4"], ja3=g["ja3"], suricata_sid=g["suricata_sid"], connections=g["connections"], recorded=max(g["recorded"]), cipher=g["cipher"]))
    return rows, rules


def csv_text(rows):
    buf = io.StringIO()
    w = csv.DictWriter(buf, COLUMNS, lineterminator="\n", extrasaction="ignore")
    w.writeheader()
    w.writerows(rows)
    return buf.getvalue()


def doc_text(rows, rules):
    raw = [json.loads(line) for line in (LAB / "captures.jsonl").read_text(encoding="utf-8").splitlines()]
    unstable = sorted({r["label"] for r in raw if not r["label"].startswith(("chromium", "python curl_cffi:chrome")) and r["connections"] != 3})
    if unstable:
        sys.exit(f"these clients did not send one fingerprint on three connections, so the page's claim is wrong: {unstable}")
    python = [r for r in rows if r["stack"] == "Python"]
    count = lambda rs, key: len({r[key] for r in rs})  # noqa: E731
    out = [
        "# TLS client fingerprints of the HTTP clients agentic frameworks use",
        "",
        "<!-- Generated by tools/build_tls_table.py from lab/tls-fingerprints/captures.jsonl. Edit the script, not this file. -->",
        "",
        "When a framework talks to a target over HTTPS, a network sensor cannot read the user agent or the path. It can read the",
        "TLS ClientHello, and the ClientHello of an HTTP client library differs from a browser's. This page holds the JA3 and JA4",
        "fingerprints of the client libraries the frameworks in this repository are built on, measured in a lab, and explains the",
        "Suricata rules built from them.",
        "",
        "**A fingerprint names the TLS stack, never the framework.** Every Python program on the same OpenSSL sends the same",
        "handshake, whether it is an attack agent, a backup script or a monitoring check. Treat a match as \"a scripted client, not",
        "a browser\", use it for hunting and as context next to other alerts, and never block on it alone.",
        "",
        "## What was measured",
        "",
        f"- {sum(r['connections'] for r in raw)} handshakes from {len({r['label'] for r in raw})} combinations of client, client version and runtime, recorded on {max(r['recorded'] for r in raw)}.",
        "  Each client connected three times to a TLS server on the same machine, which kept the first record of every connection.",
        "- Python `requests`, `httpx`, `aiohttp`, `urllib` and the OpenAI and Anthropic SDKs, on Python 3.9 to 3.14 with OpenSSL 1.1.1, 3.0 and 3.5.",
        "  Go `net/http` on Go 1.21 to 1.27. Node.js 18 to 24 with the `https` module, `fetch` and axios. curl 8.5.0.",
        "- For contrast: Chromium as Playwright drives it, and `curl_cffi`, a Python client that copies a browser's handshake.",
        f"- JA3 and JA4 are computed from the recorded bytes by [`ja.py`](../lab/tls-fingerprints/ja.py). [`verify.py`](../lab/tls-fingerprints/verify.py) replays",
        "  every recording and checks each JA3 against Wireshark and against a Suricata `ja3.hash` rule, and each JA4 against Wireshark.",
        "- The recordings are in [`captures.jsonl`](../lab/tls-fingerprints/captures.jsonl), and the full table with every JA3 and JA4 is",
        "  [`fingerprints.csv`](../lab/tls-fingerprints/fingerprints.csv). To repeat the measurement, see [the lab's README](../lab/tls-fingerprints/README.md).",
        "",
        "## What the measurements show",
        "",
        "- **Every scripted client is stable.** Each one sent the same JA3 and JA4 on all three connections. Chromium and the client that",
        f"  copies it shuffle their extension order, so their JA3 changes on every connection. Chromium's JA4 also took {count([r for r in rows if r['stack'].startswith('Chromium')], 'ja4')} values in the lab,",
        "  because the same build does not send the same set of extensions every time.",
        f"- **The fingerprint follows the TLS library, then the client library.** The Python clients produced {count(python, 'ja4')} JA4 and {count(python, 'ja3')} JA3 values,",
        "  because OpenSSL 1.1.1, 3.0 and 3.5 each send a different handshake for the same Python code. A list of hashes for \"Python\" is",
        "  therefore always incomplete, and goes stale with the next OpenSSL release.",
        f"- **The cipher list is what stays put.** Those {count(python, 'ja3')} Python values use only {count([r for r in python if r['suricata_sid'] in ('3801060', '3801061')], 'cipher')} cipher lists that are Python's own, plus OpenSSL's default list.",
        f"  The {count([r for r in rows if r['stack'] == 'Go'], 'runtime')} Go releases use {count([r for r in rows if r['stack'] == 'Go'], 'cipher')} lists and the {len({v for r in rows if r['stack'] == 'Node.js' for v in r['runtime'][5:].split(', ')})} Node.js releases use {count([r for r in rows if r['stack'] == 'Node.js'], 'cipher')}. The Suricata rules match the cipher list for that reason.",
        "- **Client libraries overlap.** `httpx` 0.28 and 0.29, `aiohttp` 3.13 and 3.14 and the current OpenAI and Anthropic SDKs send the same",
        "  handshake. `aiohttp` 3.10 and earlier differs from them only in sending no ALPN. `httpx` before 0.28 sends the cipher list of `requests`",
        "  on urllib3 1.x. axios sends what the Node `https` module sends.",
        "- **Old Python looks like curl.** Python 3.9, and one Python 3.12.3 build that was compiled to keep OpenSSL's defaults, send OpenSSL's",
        "  default cipher list, the same one curl sends. `requests` on that build has the same JA3 and JA4 as `curl --http1.1`.",
        "- **A client that copies a browser is not caught.** `curl_cffi` copying Chrome sent Chrome's cipher list and a Chrome user agent.",
        "  Frameworks that use it, or that drive a real browser through Playwright, look like a browser at this layer.",
        "",
        "## Suricata rules",
        "",
        "[`behaviors/suricata/tls-clients.rules`](../behaviors/suricata/tls-clients.rules) has two rules per TLS stack. Both read the cipher list from the JA3 string",
        "(`ja3.string`), so they need no JA4 support. They are tested on Suricata 7.0.3. Both are confidence Low, alert only, and ship in the hunting download.",
        "",
        "- **Seen**: a scripted client completed a TCP connection and sent a ClientHello from `$EXTERNAL_NET` to `$HTTP_SERVERS`. One alert per source address per hour.",
        "- **Burst**: 30 such handshakes from one source address in 60 seconds. One alert per source per 60 seconds while it lasts.",
        "",
        "| TLS stack | Seen | Burst | Clients recorded with this cipher list | JA4 values recorded |",
        "|---|---|---|---|---|",
    ]
    for sid, name, _ in rules:
        mine = [r for r in rows if r["suricata_sid"] == str(sid)]
        clients = sorted({r["client"] for r in mine if r["stack"] != "Python" or sid != 3801064}, key=str.lower)
        borrowed = sorted({v for r in mine if r["stack"] == "Python" and sid == 3801064 for v in r["runtime"][7:].split(", ")}, key=version_key)
        if borrowed:
            clients.append(f"the Python clients of the first row when they run on Python {' or '.join(borrowed)}")
        out.append(f"| {name} | {sid} | {sid + 5} | {', '.join(clients)} | {'<br>'.join(f'`{j}`' for j in sorted({r['ja4'] for r in mine}))} |")
    out += [
        "",
        "What to expect from them:",
        "",
        "- They fire on every scripted client, wanted or not: API integrations, uptime checks, webhooks, feed readers, your own automation",
        "  coming in from outside. On a server whose visitors should be people with browsers they are a short list worth reading. On an API they are noise.",
        "- The burst rule counts handshakes, not requests. A client that keeps its connection open sends many requests over one handshake and stays",
        "  under the count; a tool that opens a connection per request crosses it quickly. Change `count` and `seconds` to suit your servers.",
        "- The source must be outside `$HOME_NET`. Scripts inside the network calling inside servers, and inside hosts calling out, do not alert.",
        "- Behind a CDN, a load balancer or a reverse proxy that ends TLS, Suricata sees the proxy's handshake and not the visitor's.",
        "  The rules only help where Suricata sees the client's own TLS connection.",
        "- JA3 must be left at its default (`app-layer.protocols.tls.ja3-fingerprints: auto`, or `yes`). If your `suricata.yaml` sets it to `no`,",
        "  these rules are rejected and `suricata -T` fails, so leave this file out or turn JA3 back on.",
        "",
        "## Using the fingerprints elsewhere",
        "",
        "The stronger use of these values is where one log line has both the TLS fingerprint and the user agent: CDN and WAF logs, or a reverse",
        "proxy that records JA3 or JA4. A request whose user agent claims a browser while its JA4 is one of the Python, Go or Node.js values in",
        "[`fingerprints.csv`](../lab/tls-fingerprints/fingerprints.csv) is a script pretending to be a browser. The table lists the user agent each client sends by default next to its",
        "fingerprints for that comparison. No rule for it ships here yet, because it has not been tested against real logs.",
        "",
        "## Limits of the measurement",
        "",
        "- OpenSSL 3.1 to 3.4, 3.6 and later were not measured. A Python on one of them may send a cipher list that is not in the rules.",
        "- Go was measured on x86-64 with AES hardware support. Go orders its ciphers differently on processors without it.",
        "- curl was measured in one version (8.5.0 on OpenSSL 3.0.13). Rust (`reqwest`) and Java clients were not measured.",
        "- A client can set its own cipher list, and then none of these values apply to it.",
        "- JA4 is computed as the specification says, ignoring GREASE values everywhere. Current Chromium puts a GREASE value in its signature",
        "  algorithm list, and Wireshark 4.2.2 keeps it, so Wireshark shows a different last section for Chromium. All other values agree.",
        "- The rules were tested on Suricata 7.0.3. `ja4.hash` rules are not shipped: the keyword needs a newer Suricata than the tests run on.",
        "",
        "## JA4 by client",
        "",
        "Every JA3 and the versions behind each row are in [`fingerprints.csv`](../lab/tls-fingerprints/fingerprints.csv).",
        "",
        "| JA4 | Stack | Clients and versions recorded | TLS library | User agent sent | Rule |",
        "|---|---|---|---|---|---|",
    ]
    by_ja4 = {}
    for r in rows:
        by_ja4.setdefault((r["stack"], r["ja4"]), []).append(r)
    for (stack, ja4), rs in by_ja4.items():
        clients = "<br>".join(f"{r['client']} {r['client_versions']}".strip() + (f" on {r['runtime']}" if r["stack"] in ("Go", "Node.js") else "") for r in rs)
        tls = versions(v for r in rs for v in ([r["tls_library"]] if not r["tls_library"].startswith("OpenSSL") else r["tls_library"][8:].split(", ")))
        tls = ("OpenSSL " if rs[0]["tls_library"].startswith("OpenSSL") else "") + tls
        agents = "<br>".join(sorted({"`" + u.strip() + "`" if "/" in u or u.strip() == "node" else u.strip() for r in rs for u in r["user_agent"].split(" | ")}))
        out.append(f"| `{ja4}` | {stack} | {clients} | {tls} | {agents} | {rs[0]['suricata_sid']} |")
    return "\n".join(out) + "\n"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    rows, rules = table()
    stale = []
    for path, text in ((CSV_OUT, csv_text(rows)), (DOC_OUT, doc_text(rows, rules))):
        if args.check:
            if not path.exists() or path.read_text(encoding="utf-8") != text:
                stale.append(str(path.relative_to(ROOT)))
        else:
            path.write_text(text, encoding="utf-8")
    if stale:
        sys.exit(f"out of date: {', '.join(stale)}. Run tools/build_tls_table.py and commit the result.")
    print(f"tls table: {len(rows)} rows, {len({r['ja4'] for r in rows})} JA4 values, {len(rules)} rule pairs")


if __name__ == "__main__":
    main()
