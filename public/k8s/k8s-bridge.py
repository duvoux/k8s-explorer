#!/usr/bin/env python3
"""Local bridge between https://duvoux.net/k8s and the Kubernetes cluster of this machine.

    python3 k8s-bridge.py [--port 8790] [--kubeconfig FILE|DIR ...] [--context NAME ...]
                          [--exec] [--write] [--secrets] [--origin URL] [--no-default-origin]
                          [--flows [auto|relay|hubble|conntrack|ebpf]] [--hubble-server ADDR] [--flows-remove]

It starts `kubectl proxy` (your kubeconfig, your rights) on a random local port and exposes
it on http://127.0.0.1:<port> to the /k8s page only:
  - listens on 127.0.0.1, answers only Host 127.0.0.1/localhost (no DNS rebinding);
  - answers only the allowed origin (https://duvoux.net) with CORS; --origin adds another page
    (e.g. your own build of it on localhost), --no-default-origin then drops duvoux.net;
  - every request needs the random token printed at start (Authorization: Bearer);
  - read-only by default: GET only, no exec/attach/port-forward/proxy sub-resources;
  - --exec adds one thing: a shell in a pod (WebSocket to pods/<name>/exec);
  - --write adds changes to ONE object at a time: PUT (edit), PATCH (scale, restart) and
    DELETE on <resource>/<name> or <name>/scale, never on a whole collection; every
    change is printed here; secrets stay read-only unless --secrets is also given;
  - secret values stay hidden: secrets can only be listed as a table (name, type, keys
    count) unless you pass --secrets;
  - --flows shows the network flows between pods, services and the outside, without being
    intrusive by default: it reads Hubble Relay when Cilium has it (a port-forward to the
    hubble-relay service, or --hubble-server, plus the hubble CLI on this machine), nothing
    installed and no exec. With no such source, the page shows what the NetworkPolicies
    allow, from the objects alone. Observing traffic anywhere else needs an explicit choice:
    --flows hubble runs `hubble observe` in the cilium-agent pods (kubectl exec in
    kube-system), --flows conntrack|ebpf installs a small agent, a privileged DaemonSet in the
    namespace k8s-flows that reads conntrack on each node (ebpf: plus dropped packets and TCP
    retransmits through bpftrace), removed at Ctrl+C (--flows-remove removes a leftover one). --write also lets the page create
    NetworkPolicies (block a flow, isolate a pod).
Several clusters: --kubeconfig can be repeated (a file, a folder of kubeconfig files, or a
list like KUBECONFIG); the page lists every context found and switches between them without
restarting the bridge. --context can be repeated too: then only those contexts are offered,
and the bridge starts on the first one. With several contexts and no --context, no context is
used until you pick one in the page (never kubectl's current context by surprise).
Whois: in the flows view, a public address can be looked up (RDAP through rdap.org, which hands over
to the registry that owns it, plus its reverse DNS). The bridge does it only when you click, and
only for public addresses.
Nothing goes through duvoux.net: the page talks to this bridge from your browser.
Stop it with Ctrl+C. Python 3.8+ standard library only, plus kubectl in the PATH.
"""

import argparse
import hmac
import http.client
import json
import os
import re
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, unquote, urlsplit

VERSION = "5"
PAGE = "https://duvoux.net/k8s"
# Sub-resources that are not plain reads (interactive or tunnelling)
DENIED = re.compile(r"/(exec|attach|portforward|proxy)(/|$)")
TABLE = "application/json;as=Table;v=v1;g=meta.k8s.io"
EXEC_PATH = re.compile(r"^/api/v1/namespaces/[a-z0-9][a-z0-9.-]*/pods/[a-z0-9][a-z0-9.-]*/exec$")
# The browser cannot set headers on a WebSocket: the token travels as a sub-protocol
TOKEN_PROTO = "bridge.token."
# --write: one named object (or its scale sub-resource), never a collection (no deletecollection)
OBJECT_PATH = re.compile(
    r"^/(api/v1|apis/[a-z0-9.-]+/v[a-z0-9]+)(/namespaces/[a-z0-9][a-z0-9.-]*)?/[a-z][a-z0-9.-]*/[A-Za-z0-9][A-Za-z0-9._:-]*(/scale)?$")
WRITE_TYPES = {"application/yaml", "application/json", "application/merge-patch+json",
               "application/strategic-merge-patch+json"}
WRITE_QUERY = {"dryRun", "fieldValidation", "propagationPolicy", "gracePeriodSeconds"}
MAX_BODY = 4 << 20
# --write: the only collections the page may create objects in (network policies for the flows view)
CREATE_PATH = re.compile(
    r"^/apis/(networking\.k8s\.io/v1/namespaces/[a-z0-9][a-z0-9.-]*/networkpolicies"
    r"|cilium\.io/v2/namespaces/[a-z0-9][a-z0-9.-]*/ciliumnetworkpolicies)$")


def parse_args():
    p = argparse.ArgumentParser(description="Bridge between duvoux.net/k8s and your local cluster (read-only by default).")
    p.add_argument("--port", type=int, default=8790, help="local port (default 8790)")
    p.add_argument("--context", action="append", default=[],
                   help="kubeconfig context; repeat it to offer several (the first one is used at start)")
    p.add_argument("--kubeconfig", action="append", default=[],
                   help="kubeconfig file, folder of kubeconfig files or path list; repeatable (default: kubectl's)")
    p.add_argument("--exec", action="store_true", help="allow a shell in pods (kubectl exec)")
    p.add_argument("--write", action="store_true", help="allow editing, scaling, restarting and deleting objects")
    p.add_argument("--secrets", action="store_true", help="also allow reading (and with --write, editing) secrets")
    p.add_argument("--environment", metavar="PATH",
                   help="image for the reflections of the 3D view (.env, .hdr, or an equirectangular .jpg/.png, 32 MB max), "
                        "served read-only to the page on GET /environment; default: ~/.config/k8s-explorer/environment.env|hdr|jpg|png if it exists")
    p.add_argument("--background", metavar="PATH",
                   help="picture behind the sphere and 3D views (.jpg/.png, 32 MB max), served read-only to the page on "
                        "GET /background; default: ~/.config/k8s-explorer/background.jpg|jpeg|png if it exists")
    p.add_argument("--origin", action="append", default=[],
                   help="extra allowed page origin, e.g. http://localhost:4321 for `make dev`")
    p.add_argument("--no-default-origin", action="store_true",
                   help="do not allow https://duvoux.net: only the --origin pages (your own build of the page)")
    p.add_argument("--exit-on-stdin-eof", action="store_true",
                   help="stop when standard input closes (used by the desktop app, so the bridge never outlives it)")
    p.add_argument("--flows", nargs="?", const="auto", choices=["auto", "relay", "hubble", "conntrack", "ebpf"],
                   help="network flows. auto (default): Hubble Relay if available, else none (the page shows what "
                        "policies allow); relay: Hubble Relay; hubble: exec in cilium-agent; conntrack, ebpf: install "
                        "the privileged k8s-flows agent (removed at exit)")
    p.add_argument("--hubble-server", help="Hubble Relay address (host:port) instead of a port-forward to kube-system/hubble-relay")
    p.add_argument("--hubble-arg", action="append", default=[],
                   help="extra argument for `hubble observe` (TLS, filters…), e.g. --hubble-arg=--tls; repeatable")
    p.add_argument("--flows-image", default="alpine:3.21",
                   help="agent image (python3 and, for ebpf, bpftrace are added with apk when missing)")
    p.add_argument("--flows-remove", action="store_true", help="remove the k8s-flows agent and exit")
    p.add_argument("--all", action="store_true", help="every action the bridge offers, as --write --exec (not --secrets: give it yourself)")
    a = p.parse_args()
    if a.all:  # a shortcut, said out loud: what it turns on is printed at startup and shown in the page
        for k in ('write', 'exec'):
            setattr(a, k, True)
        print("--all: --write --exec" + (" (not --secrets)"))
    return a


def kubectl_args(args):
    """kubectl on the selected context (args.kc: its kubeconfig file, None for kubectl's default)."""
    a = ["kubectl"]
    if getattr(args, "kc", None):
        a += ["--kubeconfig", args.kc]
    if getattr(args, "ctx", None):
        a += ["--context", args.ctx]
    return a


def kubeconfig_files(args):
    """Files given with --kubeconfig (folders expanded, path lists split); [None] = kubectl's default."""
    files = []
    for item in args.kubeconfig:
        for part in item.split(os.pathsep):
            part = os.path.expanduser(part)
            if not part:
                continue
            if os.path.isdir(part):
                files += sorted(os.path.join(part, f) for f in os.listdir(part)
                                if not f.startswith(".") and os.path.isfile(os.path.join(part, f)))
            elif os.path.isfile(part):
                files.append(part)
            else:
                sys.exit(f"--kubeconfig {part}: no such file or folder")
    return list(dict.fromkeys(os.path.abspath(f) for f in files)) or [None]


def find_contexts(args):
    """Every context of the kubeconfig files: [{id, name, file, cluster, namespace}] (no credentials)."""
    found = []
    for f in kubeconfig_files(args):
        cmd = ["kubectl"] + (["--kubeconfig", f] if f else []) + ["config", "view", "-o", "json"]
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
            conf = json.loads(r.stdout) if r.returncode == 0 else {}
        except (OSError, subprocess.SubprocessError, ValueError):
            conf = {}
        if not isinstance(conf, dict) or not conf.get("contexts"):
            if f:
                print(f"kubeconfig {f}: no context found")
            continue
        for c in conf.get("contexts") or []:
            ctx = c.get("context") or {}
            found.append({"name": c.get("name", ""), "file": f, "cluster": ctx.get("cluster", ""),
                          "namespace": ctx.get("namespace", "")})
    if args.context:
        wanted = []
        for n in args.context:
            match = [c for c in found if c["name"] == n]
            if not match:
                sys.exit(f"--context {n}: not found in the kubeconfig file(s)")
            wanted += [c for c in match if c not in wanted]
        found = wanted
    names = [c["name"] for c in found]
    for c in found:  # ids stay readable; a name found in two files gets its file name added
        c["id"] = c["name"] if names.count(c["name"]) == 1 else f"{c['name']}@{os.path.basename(c['file'] or 'default')}"
    return found


_WHOIS = {}


def whois(ip):
    """RDAP summary of a public IP address (owner, range, country, abuse contact) plus its reverse DNS."""
    import ipaddress
    import urllib.request
    a = ipaddress.ip_address(ip)  # ValueError on garbage
    if not a.is_global:
        raise ValueError("not a public address")
    ip = str(a)
    hit = _WHOIS.get(ip)
    if hit and time.time() - hit[0] < 3600:
        return hit[1]
    req = urllib.request.Request("https://rdap.org/ip/" + quote(ip),
                                 headers={"Accept": "application/rdap+json", "User-Agent": "k8s-bridge"})
    with urllib.request.urlopen(req, timeout=10) as resp:
        d = json.loads(resp.read(2_000_000))

    def vcard(e):
        out = {}
        for item in (e.get("vcardArray") or [None, []])[1]:
            if len(item) >= 4 and item[0] in ("fn", "email", "adr", "tel") and item[0] not in out:
                v = item[3]
                if item[0] == "adr":
                    v = (item[1] or {}).get("label") or " ".join(x for x in (v if isinstance(v, list) else [v]) if isinstance(x, str) and x)
                out[item[0]] = str(v).replace("\n", ", ").strip()
        return out

    contacts = []

    def walk(ents, depth=0):
        for e in ents or []:
            v = vcard(e)
            contacts.append({"roles": e.get("roles") or [], "handle": e.get("handle", ""), **v})
            if depth < 3:
                walk(e.get("entities"), depth + 1)

    walk(d.get("entities"))
    cidrs = [f"{c.get('v4prefix') or c.get('v6prefix')}/{c.get('length')}" for c in d.get("cidr0_cidrs") or []]
    events = {e.get("eventAction"): (e.get("eventDate") or "")[:10] for e in d.get("events") or []}
    owner = next((c for c in contacts if "registrant" in c["roles"] and c.get("fn")), None) \
        or next((c for c in contacts if c.get("fn")), {})
    abuse = next((c for c in contacts if "abuse" in c["roles"] and c.get("email")), {})
    rdns = []

    def lookup():
        try:
            rdns.append(socket.gethostbyaddr(ip)[0])
        except OSError:
            pass
    t = threading.Thread(target=lookup, daemon=True)
    t.start()
    t.join(3)
    out = {
        "ip": ip, "rdns": rdns[0] if rdns else "",
        "name": d.get("name", ""), "handle": d.get("handle", ""), "type": d.get("type", ""),
        "range": f"{d.get('startAddress', '')} – {d.get('endAddress', '')}".strip(" –"), "cidrs": cidrs,
        "country": d.get("country", ""), "parent": d.get("parentHandle", ""),
        "owner": owner.get("fn", ""), "address": owner.get("adr", ""),
        "abuse": abuse.get("email", ""),
        "registered": events.get("registration", ""), "changed": events.get("last changed", ""),
        "remarks": [" ".join(r.get("description") or [])[:300] for r in (d.get("remarks") or [])[:3]],
        "source": next((l.get("href") for l in d.get("links") or [] if l.get("rel") == "self"), ""),
        "contacts": [{k: c.get(k, "") for k in ("roles", "fn", "email", "handle")} for c in contacts[:8]],
    }
    _WHOIS[ip] = (time.time(), out)
    return out


def public_contexts(cfg):
    return [{"id": c["id"], "name": c["name"], "cluster": c["cluster"], "namespace": c["namespace"],
             "file": os.path.basename(c["file"]) if c["file"] else ""} for c in cfg["contexts"]]


def start_proxy(args):
    """kubectl proxy on a random port for the selected context; returns (process, port). Raises on failure."""
    proc = subprocess.Popen(
        kubectl_args(args) + ["proxy", "--address=127.0.0.1", "--port=0"]
        # kubectl proxy refuses exec and attach by default; with --exec only attach stays refused
        + (["--reject-paths=^/api/.*/pods/.*/attach"] if args.exec else []),
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    )
    line = proc.stdout.readline()
    m = re.search(r"127\.0\.0\.1:(\d+)", line)
    if not m:
        proc.kill()
        raise RuntimeError(f"kubectl proxy did not start: {line.strip() or proc.stdout.read().strip()}")
    # keep draining its output so it never blocks
    threading.Thread(target=lambda: [None for _ in proc.stdout], daemon=True).start()
    return proc, int(m[1])


def switch_context(cfg, ctx_id):
    """Move the bridge to another context: flows agent removed from the old cluster, new kubectl proxy."""
    args = cfg["args"]
    target = next((c for c in cfg["contexts"] if c["id"] == ctx_id), None)
    if not target:
        raise ValueError(f"unknown context {ctx_id}")
    with cfg["switch_lock"]:
        if cfg["ctx_id"] == ctx_id:
            return
        old = cfg["flows"]
        cfg["flows"] = None
        if old:
            old.stop()
        if cfg["proc"]:
            cfg["proc"].terminate()
            cfg["proc"], cfg["proxy_port"] = None, None
        args.kc, args.ctx = target["file"], target["name"]
        cfg["ctx_id"], cfg["context"] = ctx_id, target["name"]
        cfg["proc"], cfg["proxy_port"] = start_proxy(args)
        print(f"context: {target['name']}" + (f" ({target['file']})" if target["file"] else ""))
        if args.flows:
            cfg["flows"] = Flows(args, cfg)
            threading.Thread(target=cfg["flows"].start_safe, daemon=True).start()


# ── --flows: network flows ────────────────────────────────────────────────────────────────────────
# The agent runs on every node (hostNetwork: it sees the node's conntrack table, where pod traffic is
# tracked). Every 5 s it prints one JSON line to its log; the bridge reads these logs (a plain GET) and
# serves them to the page on /flows. Nothing is written on the nodes except nf_conntrack_acct=1 (byte
# counters), restored when the agent stops.

FLOWS_NS = "k8s-flows"
FLOWS_LABEL = "app.kubernetes.io/name=k8s-flows-agent"
FLOWS_KEEP = 15 * 60  # seconds of history served to the page

AGENT = r'''
import json, os, re, signal, subprocess, threading, time
NODE = os.environ.get("NODE_NAME", "?")
MODE = os.environ.get("FLOWS_MODE", "conntrack")
IV = 5
ACCT = "/proc/sys/net/netfilter/nf_conntrack_acct"
CT = "/proc/net/nf_conntrack"
PROTO = {1: "icmp", 6: "tcp", 17: "udp", 58: "icmpv6", 132: "sctp"}
CLOSING = {"FIN_WAIT", "CLOSE_WAIT", "LAST_ACK", "TIME_WAIT", "CLOSE"}

def rd(p):
    try:
        with open(p) as f:
            return f.read()
    except OSError:
        return None

def wr(p, v):
    try:
        with open(p, "w") as f:
            f.write(v)
        return True
    except OSError:
        return False

prev_acct = (rd(ACCT) or "").strip()
acct = prev_acct == "1" or wr(ACCT, "1")

def stop(*_):
    if prev_acct == "0":
        wr(ACCT, "0")
    os._exit(0)

signal.signal(signal.SIGTERM, stop)
signal.signal(signal.SIGINT, stop)

def parse(line):
    t = line.split()
    proto = t[2]
    state = t[5] if proto == "tcp" and len(t) > 5 else ""
    tup = [{}, {}]
    i = -1
    for w in t:
        k, eq, v = w.partition("=")
        if not eq:
            continue
        if k == "src":
            i += 1
        if 0 <= i <= 1 and k in ("src", "dst", "sport", "dport", "packets", "bytes", "id", "type"):
            tup[i].setdefault(k, v)
    return proto, state, "[UNREPLIED]" in t, tup

prev = {}  # entry → (counters, last read where it was seen)
reads = 0

def conntrack():
    """Per (proto, client, original destination, port, real destination, port): tracked connections, new ones,
    packets / bytes both ways since the last read, unreplied ones, established ones."""
    global reads
    reads += 1
    agg = {}
    for line in (rd(CT) or "").splitlines():
        try:
            proto, state, unrep, (o, r) = parse(line)
        except (IndexError, ValueError):
            continue
        src = o.get("src", "")
        if not src or src.startswith("127.") or src == "::1":
            continue
        key = (proto, src, o.get("dst"), o.get("sport"), o.get("dport"), o.get("id"))
        c = (int(o.get("packets", 0)), int(o.get("bytes", 0)), int(r.get("packets", 0)), int(r.get("bytes", 0)))
        p = prev.get(key)
        p = p and p[0]
        d = c if p is None or c[0] < p[0] or c[2] < p[2] else tuple(a - b for a, b in zip(c, p))
        prev[key] = (c, reads)
        ak = (proto, src, o.get("dst", ""), o.get("dport", o.get("type", "")), r.get("src", ""), r.get("sport", ""))
        a = agg.get(ak)
        if a is None:
            a = agg[ak] = [0, 0, 0, 0, 0, 0, 0, 0]
        a[0] += 1
        a[1] += p is None
        for j in range(4):
            a[2 + j] += d[j]
        a[6] += unrep
        a[7] += state == "ESTABLISHED"
    for k in [k for k, v in prev.items() if v[1] < reads - 2]:
        del prev[k]
    rows = sorted(([*k, *v] for k, v in agg.items()), key=lambda x: -(x[9] + x[11] + x[7]))
    return rows[:3000]

# ── ebpf: dropped packets (kfree_skb, with the kernel's reason) and TCP retransmits ──
BT = r"""
tracepoint:skb:kfree_skb
{
  $skb = (struct sk_buff *)args.skbaddr;
  if ($skb->protocol == 8 && $skb->network_header != 0xffff) {
    $ip = (struct iphdr *)($skb->head + $skb->network_header);
    $l4 = $skb->head + $skb->network_header + ((uint64)$ip->ihl << 2);
    $p = $ip->protocol;
    $dp = (uint64)0;
    if ($p == 6 || $p == 17) { $raw = (uint64)*(uint16 *)($l4 + 2); $dp = (($raw & 0xff) << 8) | ($raw >> 8); }
    @d[args.reason, ksym(args.location), ntop($ip->saddr), ntop($ip->daddr), $p, $dp] = count();
  }
}
tracepoint:tcp:tcp_retransmit_skb { @r[ntop(args.saddr), ntop(args.daddr), args.dport] = count(); }
interval:s:5 { print(@d); print(@r); clear(@d); clear(@r); }
"""
REASONS = {}
# Not real network drops: clones refused by AF_PACKET sockets (tcpdump-like readers), queues purged on close
SKIP_REASONS = {"NOT_DROPPED_YET", "CONSUMED", "PACKET_SOCK_ERROR", "QUEUE_PURGE", "SOCKET_CLOSE"}
# Drops without a reason (NOT_SPECIFIED) are named after the kernel function that freed the packet; a verdict
# from netfilter (iptables, nftables, nfqueue as used by kube-network-policies) is usually a network policy.
NETFILTER = {"nfqnl_reinject", "nf_hook_slow", "nft_do_chain", "ipt_do_table", "nf_reinject"}
lock = threading.Lock()
drops, retrans = {}, {}
ebpf_err = ""

def reasons():
    for base in ("/sys/kernel/tracing", "/sys/kernel/debug/tracing"):
        fmt = rd(base + "/events/skb/kfree_skb/format")
        if fmt:
            return {int(n): s for n, s in re.findall(r'\{\s*(\d+),\s*"(\w+)"\s*\}', fmt)}
    return {}

def ebpf():
    global ebpf_err
    REASONS.update(reasons())
    try:
        p = subprocess.Popen(["bpftrace", "-f", "json", "-e", BT], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    except OSError as e:
        ebpf_err = f"bpftrace: {e}"
        return
    for line in p.stdout:
        try:
            m = json.loads(line)
        except ValueError:
            if "ERROR" in line or "error" in line:
                ebpf_err = line.strip()[:300]
            continue
        if m.get("type") != "map":
            continue
        for name, data in (m.get("data") or {}).items():
            with lock:
                for k, n in (data or {}).items():
                    f = k.split(",") if isinstance(k, str) else list(k)
                    if name == "@d" and len(f) == 6:
                        r = REASONS.get(int(f[0]), f[0])
                        if r in SKIP_REASONS or f[2].startswith("127.") or f[3].startswith("127."):
                            continue
                        if r == "NOT_SPECIFIED":
                            fn = f[1].split("+")[0]
                            r = "NETFILTER_DROP" if fn in NETFILTER else "NOT_SPECIFIED@" + fn
                        kk = (r, f[2], f[3], PROTO.get(int(f[4]), f[4]), int(f[5]))
                        drops[kk] = drops.get(kk, 0) + n
                    elif name == "@r" and len(f) == 3:
                        kk = (f[0], f[1], int(f[2]))
                        retrans[kk] = retrans.get(kk, 0) + n
    ebpf_err = ebpf_err or f"bpftrace stopped ({p.wait()})"

if MODE == "ebpf":
    threading.Thread(target=ebpf, daemon=True).start()

conntrack()  # first read: only primes the counters
seq, last = 0, time.time()
while True:
    time.sleep(IV - (time.time() - last) % IV)
    now = time.time()
    seq += 1
    out = {"v": 1, "node": NODE, "mode": MODE, "seq": seq, "t": round(now, 3), "dt": round(now - last, 3), "acct": acct}
    last = now
    if os.path.exists(CT):
        out["flows"] = conntrack()
    else:
        out["err"] = "no /proc/net/nf_conntrack on this node (conntrack module not loaded?)"
    if MODE == "ebpf":
        with lock:
            out["drops"] = [[*k, n] for k, n in sorted(drops.items(), key=lambda x: -x[1])[:1000]]
            out["retrans"] = [[*k, n] for k, n in sorted(retrans.items(), key=lambda x: -x[1])[:1000]]
            drops.clear()
            retrans.clear()
        if ebpf_err:
            out["err"] = ebpf_err
    print(json.dumps(out, separators=(",", ":")), flush=True)
'''


def agent_manifest(mode, image):
    labels = {"app.kubernetes.io/name": "k8s-flows-agent", "app.kubernetes.io/managed-by": "k8s-bridge"}
    pkgs = "python3" + (" bpftrace" if mode == "ebpf" else "")
    need = "command -v python3" + (" && command -v bpftrace" if mode == "ebpf" else "")
    start = (
        f"({need}) >/dev/null 2>&1 || apk add -q --no-cache {pkgs} >/dev/null || exit 1; "
        # bpftrace needs tracefs / debugfs
        + ("mount -t tracefs nodev /sys/kernel/tracing 2>/dev/null; mount -t debugfs nodev /sys/kernel/debug 2>/dev/null; "
           if mode == "ebpf" else "")
        + "exec python3 -u /agent/agent.py"
    )
    return {"apiVersion": "v1", "kind": "List", "items": [
        {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": FLOWS_NS, "labels": {
            "app.kubernetes.io/managed-by": "k8s-bridge", "pod-security.kubernetes.io/enforce": "privileged"}}},
        {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "k8s-flows-agent", "namespace": FLOWS_NS, "labels": labels},
         "data": {"agent.py": AGENT}},
        {"apiVersion": "apps/v1", "kind": "DaemonSet", "metadata": {"name": "k8s-flows-agent", "namespace": FLOWS_NS, "labels": labels},
         "spec": {"selector": {"matchLabels": {"app.kubernetes.io/name": "k8s-flows-agent"}},
                  "template": {"metadata": {"labels": labels}, "spec": {
                      "hostNetwork": True, "dnsPolicy": "ClusterFirstWithHostNet", "automountServiceAccountToken": False,
                      "terminationGracePeriodSeconds": 5, "tolerations": [{"operator": "Exists"}],
                      "containers": [{
                          "name": "agent", "image": image, "command": ["sh", "-c", start],
                          "env": [{"name": "NODE_NAME", "valueFrom": {"fieldRef": {"fieldPath": "spec.nodeName"}}},
                                  {"name": "FLOWS_MODE", "value": mode}],
                          "securityContext": {"privileged": True},
                          "resources": {"requests": {"cpu": "20m", "memory": "48Mi"}, "limits": {"memory": "256Mi"}},
                          "volumeMounts": [{"name": "agent", "mountPath": "/agent"}]}],
                      "volumes": [{"name": "agent", "configMap": {"name": "k8s-flows-agent"}}]}}}},
    ]}


def run_kubectl(args, extra, stdin=None, timeout=60):
    return subprocess.run(kubectl_args(args) + extra, input=stdin, capture_output=True, text=True, timeout=timeout)


def flows_remove(args):
    r = run_kubectl(args, ["get", "namespace", FLOWS_NS, "-o", "jsonpath={.metadata.labels.app\\.kubernetes\\.io/managed-by}"])
    if r.returncode != 0:
        print(f"flows: no namespace {FLOWS_NS}, nothing to remove")
        return
    if r.stdout.strip() != "k8s-bridge":
        print(f"flows: namespace {FLOWS_NS} was not created by this bridge, left alone")
        return
    r = run_kubectl(args, ["delete", "namespace", FLOWS_NS, "--wait=false"])
    print(f"flows: agent removed (namespace {FLOWS_NS} deleted)" if r.returncode == 0 else f"flows: removal failed: {r.stderr.strip()}")


class Flows:
    """Collects flow records (agent logs, or Hubble) every 5 s and keeps the last FLOWS_KEEP seconds."""

    def __init__(self, args, cfg):
        self.args, self.cfg = args, cfg
        self.mode = args.flows
        self.installed = False
        self.lock = threading.Lock()
        self.records = []  # (t_ms, record)
        self.seen = {}  # (pod, seq) → t
        self.agents = {}
        self.status, self.message = "starting", ""
        self.hubble_since = {}
        self.alive = True
        self.pending = {}  # relay: node → JSON lines not collected yet
        self.relay_procs = []

    # ── setup ──
    def start_safe(self):
        try:
            self.start()
        except Exception as e:  # shown in the page instead of stopping the bridge
            self.status, self.message = "error", str(e)[:300]
            print(f"flows: {e}")

    def start(self):
        if self.mode in ("auto", "relay"):
            why = self.relay_missing()
            if not why:
                self.mode = "relay"
                print("flows: Hubble Relay" + (f" at {self.args.hubble_server}" if self.args.hubble_server else
                                               " through a port-forward") + ", nothing installed")
                threading.Thread(target=self.relay_reader, daemon=True).start()
                threading.Thread(target=self.loop, daemon=True).start()
                return
            if self.mode == "relay":
                raise RuntimeError(f"--flows relay: {why}")
            self.mode, self.status = "none", "off"
            self.message = why
            print(f"flows: no traffic source without installing anything ({why}); the page shows what the "
                  "NetworkPolicies allow. --flows conntrack|ebpf installs an agent, --flows hubble uses exec.")
            return
        cilium = self.cilium_pods()
        if self.mode == "hubble":
            if not cilium:
                raise RuntimeError("--flows hubble: no Cilium pod (label k8s-app=cilium) in kube-system")
            print(f"flows: Hubble on {len(cilium)} Cilium node(s), nothing installed")
        else:
            self.install()
        threading.Thread(target=self.loop, daemon=True).start()

    def cilium_pods(self):
        r = run_kubectl(self.args, ["get", "pods", "-n", "kube-system", "-l", "k8s-app=cilium",
                                    "--field-selector=status.phase=Running", "-o", "jsonpath={range .items[*]}{.metadata.name} {.spec.nodeName}{\"\\n\"}{end}"])
        return [l.split() for l in r.stdout.splitlines() if len(l.split()) == 2] if r.returncode == 0 else []

    def hubble_works(self, pod):
        r = run_kubectl(self.args, ["exec", "-n", "kube-system", pod[0], "-c", "cilium-agent", "--",
                                    "hubble", "observe", "--last", "1", "-o", "json"], timeout=20)
        return r.returncode == 0

    def install(self):
        # A previous agent being deleted: wait for its namespace to go, else the new one goes with it
        for i in range(60):
            r = run_kubectl(self.args, ["get", "namespace", FLOWS_NS, "-o", "jsonpath={.status.phase}"])
            if r.returncode != 0 or r.stdout.strip() != "Terminating":
                break
            if i == 0:
                print(f"flows: waiting for the previous agent (namespace {FLOWS_NS}) to be deleted…")
            time.sleep(2)
        r = run_kubectl(self.args, ["get", "namespace", FLOWS_NS, "-o", "jsonpath={.metadata.labels.app\\.kubernetes\\.io/managed-by}"])
        if r.returncode == 0 and r.stdout.strip() != "k8s-bridge":
            raise RuntimeError(f"--flows: namespace {FLOWS_NS} exists and was not created by this bridge")
        r = run_kubectl(self.args, ["apply", "-f", "-"], json.dumps(agent_manifest(self.mode, self.args.flows_image)))
        if r.returncode != 0:
            raise RuntimeError(f"--flows: could not install the agent: {r.stderr.strip()}")
        self.installed = True
        print(f"flows: agent installed ({self.mode}): privileged DaemonSet {FLOWS_NS}/k8s-flows-agent, "
              f"image {self.args.flows_image}; removed at Ctrl+C")

    # ── Hubble Relay (gRPC, read through the hubble CLI) ──
    def relay_missing(self):
        """Why Hubble Relay cannot be used, or '' when it can."""
        if not shutil.which("hubble"):
            return "no hubble CLI on this machine (https://github.com/cilium/hubble/releases)"
        if self.args.hubble_server:
            return ""
        r = run_kubectl(self.args, ["get", "service", "-n", "kube-system", "hubble-relay", "-o", "jsonpath={.spec.ports[0].port}"])
        if r.returncode != 0 or not r.stdout.strip():
            return "no hubble-relay service in kube-system (Cilium with hubble.relay.enabled)"
        self.relay_port = r.stdout.strip()
        return ""

    def open_relay(self):
        if self.args.hubble_server:
            return self.args.hubble_server
        pf = subprocess.Popen(kubectl_args(self.args) + ["port-forward", "-n", "kube-system", "svc/hubble-relay",
                                                         f"0:{self.relay_port}", "--address=127.0.0.1"],
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        self.relay_procs.append(pf)
        line = pf.stdout.readline()
        m = re.search(r"127\.0\.0\.1:(\d+)", line)
        if not m:
            raise RuntimeError(f"port-forward to hubble-relay: {line.strip() or pf.stdout.read().strip()}")
        threading.Thread(target=lambda: [None for _ in pf.stdout], daemon=True).start()
        return f"127.0.0.1:{m[1]}"

    def close_relay(self):
        for p in self.relay_procs:
            if p.poll() is None:
                p.terminate()
        self.relay_procs = []

    def relay_reader(self):
        """`hubble observe --follow` on the relay, lines kept per node until the next collection."""
        while self.alive:
            err = ""
            try:
                server = self.open_relay()
                obs = subprocess.Popen(["hubble", "observe", "--server", server, "--follow", "-o", "json", *self.args.hubble_arg],
                                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                self.relay_procs.append(obs)
                self.status, self.message = "running", ""
                for line in obs.stdout:
                    if not self.alive:
                        break
                    m = re.search(r'"node_name":"([^"]*)"', line)
                    node = m[1] if m else "?"
                    with self.lock:
                        buf = self.pending.setdefault(node, [])
                        if len(buf) < 200000:  # a very busy cluster: keep the first ones of each 5 s window
                            buf.append(line)
                err = (obs.stderr.read() or "").strip()[-300:]
            except Exception as e:
                err = str(e)[:300]
            self.close_relay()
            if self.alive:
                self.status, self.message = "error", err or "hubble observe stopped"
                time.sleep(5)

    def collect_relay(self):
        now = time.time()
        with self.lock:
            pending, self.pending = self.pending, {}
        agents = dict(self.agents)
        for node, lines in pending.items():
            rec = hubble_record("".join(lines), node, now)
            rec["mode"], rec["dt"] = "relay", 5
            self.add(rec, (node, int(now * 1000)))
            agents[node] = {"node": node, "pod": "hubble-relay", "ready": True, "phase": "Running", "acct": None,
                            "last": now * 1000, "error": ""}
        self.agents = agents

    def stop(self):
        self.alive = False
        self.close_relay()
        if self.installed:
            flows_remove(self.args)
            self.installed = False

    # ── collection ──
    def api(self, path):
        if not self.cfg["proxy_port"]:
            raise OSError("no context selected")
        conn = http.client.HTTPConnection("127.0.0.1", self.cfg["proxy_port"], timeout=20)
        try:
            conn.request("GET", path, headers={"Accept": "application/json"})
            r = conn.getresponse()
            body = r.read()
            if r.status != 200:
                raise OSError(f"HTTP {r.status} on {path.split('?')[0]}")
            return body
        finally:
            conn.close()

    def loop(self):
        while self.alive:
            t0 = time.time()
            try:
                if self.mode == "relay":
                    self.collect_relay()
                elif self.mode == "hubble":
                    self.collect_hubble()
                else:
                    self.collect_agents()
            except Exception as e:  # keep collecting: the page shows the error
                self.status, self.message = "error", str(e)[:300]
            with self.lock:
                cut = (time.time() - FLOWS_KEEP) * 1000
                self.records = [x for x in self.records if x[0] >= cut]
                self.seen = {k: v for k, v in self.seen.items() if v >= cut}
            time.sleep(max(0.5, 5 - (time.time() - t0)))

    def add(self, rec, key):
        t = rec.get("t", time.time()) * 1000
        with self.lock:
            if key in self.seen:
                return
            self.seen[key] = t
            self.records.append((t, rec))

    def collect_agents(self):
        pods = json.loads(self.api(f"/api/v1/namespaces/{FLOWS_NS}/pods?labelSelector={quote(FLOWS_LABEL)}"))["items"]
        agents = {}
        for p in pods:
            name, node = p["metadata"]["name"], p["spec"].get("nodeName", "?")
            cs = (p.get("status", {}).get("containerStatuses") or [{}])[0]
            waiting = (cs.get("state", {}).get("waiting") or {})
            term = (cs.get("lastState", {}).get("terminated") or {})
            a = {"node": node, "pod": name, "ready": bool(cs.get("ready")), "phase": p.get("status", {}).get("phase", ""),
                 "error": waiting.get("message") or waiting.get("reason") or (term.get("reason") if not cs.get("ready") else "") or ""}
            prev = self.agents.get(name, {})
            a["last"], a["acct"] = prev.get("last", 0), prev.get("acct")
            if cs.get("state", {}).get("running"):
                try:
                    logs = self.api(f"/api/v1/namespaces/{FLOWS_NS}/pods/{name}/log?container=agent&sinceSeconds=30").decode(errors="replace")
                except OSError as e:
                    a["error"] = str(e)
                    logs = ""
                for line in logs.splitlines():
                    if not line.startswith("{"):
                        continue
                    try:
                        rec = json.loads(line)
                    except ValueError:
                        continue
                    a["last"], a["acct"] = rec.get("t", 0) * 1000, rec.get("acct")
                    a["error"] = rec.get("err", "")
                    rec["src"] = rec.get("mode", self.mode)
                    self.add(rec, (name, rec.get("seq"), int(rec.get("t", 0))))
            agents[name] = a
        self.agents = agents
        ok = any(a["last"] > (time.time() - 30) * 1000 for a in agents.values())
        self.status = "running" if ok else "starting"
        self.message = "" if ok else ("no agent pod yet" if not agents else
                                      "; ".join(f"{a['node']}: {a['error'] or a['phase']}" for a in agents.values()))

    def collect_hubble(self):
        agents = {}
        for pod, node in self.cilium_pods():
            since = self.hubble_since.get(pod) or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 6))
            now = time.time()
            r = run_kubectl(self.args, ["exec", "-n", "kube-system", pod, "-c", "cilium-agent", "--", "hubble", "observe",
                                        "--since", since, "--last", "20000", "-o", "json"], timeout=30)
            a = {"node": node, "pod": pod, "ready": r.returncode == 0, "phase": "Running", "acct": None,
                 "last": now * 1000 if r.returncode == 0 else self.agents.get(pod, {}).get("last", 0),
                 "error": "" if r.returncode == 0 else r.stderr.strip()[:300]}
            agents[pod] = a
            if r.returncode != 0:
                continue
            self.hubble_since[pod] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now))
            rec = hubble_record(r.stdout, node, now)
            rec["dt"] = 5
            self.add(rec, (pod, since))
        self.agents = agents
        self.status = "running" if any(a["ready"] for a in agents.values()) else "error"
        self.message = "; ".join(f"{a['node']}: {a['error']}" for a in agents.values() if a["error"])

    def snapshot(self, since_ms):
        with self.lock:
            recs = [r for t, r in self.records if t > since_ms]
        return {"mode": self.mode, "status": self.status, "message": self.message, "now": time.time() * 1000,
                "keep": FLOWS_KEEP, "agents": list(self.agents.values()), "records": recs}


def hubble_record(text, node, now):
    """Hubble flows (one per packet event) → the agent's record format; Hubble has no byte counts."""
    flows, drops = {}, {}
    for line in text.splitlines():
        try:
            f = json.loads(line).get("flow") or {}
        except ValueError:
            continue
        ip, l4 = f.get("IP") or {}, f.get("l4") or {}
        if not ip:
            continue
        proto, port, syn = "", "", False
        for k, v in l4.items():
            proto = k.lower()
            port = str(v.get("destination_port", v.get("type", "")))
            fl = v.get("flags") or {}
            syn = bool(fl.get("SYN") and not fl.get("ACK"))
        src, dst, reply = ip.get("source", ""), ip.get("destination", ""), bool(f.get("is_reply"))
        if f.get("verdict") == "DROPPED":
            k = (f.get("drop_reason_desc") or "DROPPED", src, dst, proto, int(port or 0))
            drops[k] = drops.get(k, 0) + 1
            continue
        if reply:  # count the answer on the flow it belongs to
            sport = ""
            for v in l4.values():
                sport = str(v.get("source_port", ""))
            k = (proto, dst, src, sport, src, sport)
        else:
            k = (proto, src, dst, port, dst, port)
        a = flows.get(k)
        if a is None:
            a = flows[k] = [0, 0, 0, 0, 0, 0, 0, 0, ""]
        svc = f.get("destination_service") or {}
        if svc.get("name") and not reply:
            a[8] = f"{svc.get('namespace', '')}/{svc['name']}"
        a[1] += syn
        a[2 if not reply else 4] += 1
        a[7] = 1
    return {"v": 1, "node": node, "mode": "hubble", "src": "hubble", "t": now, "acct": False,
            "flows": [[*k, *v] for k, v in flows.items()],
            "drops": [[*k, n] for k, n in drops.items()]}


# ── Images of the views (served read-only on GET /environment and GET /background) ──
ENV_TYPES = {".env": "application/octet-stream", ".hdr": "image/vnd.radiance", ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".png": "image/png"}
ENV_MAGIC = {".env": (b"\x86\x16\x87\x96\xf6\xd6\x96\x36",), ".hdr": (b"#?RADIANCE", b"#?RGBE"), ".jpg": (b"\xff\xd8\xff",),
             ".jpeg": (b"\xff\xd8\xff",), ".png": (b"\x89PNG\r\n\x1a\n",)}
ENV_MAX = 32 * 2**20
BG_TYPES = {".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".png": "image/png"}


def env_path(arg, name, stem="environment", types=ENV_TYPES):
    """--environment / --background, else ~/.config/<name>/<stem>.<ext> if one exists, else None"""
    if arg:
        return os.path.abspath(os.path.expanduser(arg))
    base = os.path.join(os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config"), name)
    for ext in types:
        p = os.path.join(base, stem + ext)
        if os.path.isfile(p):
            return p
    return None


def env_read(path, types=ENV_TYPES, what="environment"):
    """(bytes, content type), or (None, why): only that one file, of a known type, under 32 MB"""
    if not path:
        return None, f"no {what} image (--{what} PATH, or {what}.{'|'.join(t.lstrip('.') for t in types)} in the bridge's config folder)"
    ext = os.path.splitext(path)[1].lower()
    if ext not in types:
        return None, f"{what} image: {', '.join(types)} only"
    try:
        with open(path, "rb") as f:
            data = f.read(ENV_MAX + 1)
    except OSError as e:
        return None, f"{what} image: {e.strerror}"
    if len(data) > ENV_MAX:
        return None, f"{what} image over 32 MB"
    if not data.startswith(ENV_MAGIC[ext]):
        return None, f"{what} image: not a {ext} file"
    return data, types[ext]


def make_handler(cfg):
    class Handler(BaseHTTPRequestHandler):
        server_version = "k8s-bridge/" + VERSION
        protocol_version = "HTTP/1.0"  # body ends when the connection closes: simple streaming

        def log_message(self, fmt, *a):
            if cfg["verbose"]:
                sys.stderr.write("  " + fmt % a + "\n")

        # ── guards ──
        def origin_ok(self):
            return self.headers.get("Origin") in cfg["origins"]

        def host_ok(self):
            return self.headers.get("Host", "") in cfg["hosts"]

        def cors(self):
            self.send_header("Access-Control-Allow-Origin", self.headers["Origin"])
            self.send_header("Vary", "Origin")

        def fail(self, code, msg):
            body = json.dumps({"kind": "Status", "status": "Failure", "code": code, "message": msg}).encode()
            self.send_response(code)
            if self.origin_ok():
                self.cors()
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_OPTIONS(self):
            if not (self.host_ok() and self.origin_ok()):
                return self.fail(403, "origin not allowed")
            self.send_response(204)
            self.cors()
            self.send_header("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE" if cfg["write"] else "GET, POST")
            self.send_header("Access-Control-Allow-Headers", "Authorization, Accept, Content-Type")
            self.send_header("Access-Control-Allow-Private-Network", "true")
            self.send_header("Access-Control-Max-Age", "600")
            self.end_headers()

        def do_GET(self):
            if not self.host_ok():
                return self.fail(403, "host not allowed")
            if not self.origin_ok():
                return self.fail(403, "origin not allowed (start the bridge with --origin for another page)")
            if self.headers.get("Upgrade", "").lower() == "websocket":
                return self.websocket()
            auth = self.headers.get("Authorization", "")
            if not hmac.compare_digest(auth.encode(), ("Bearer " + cfg["token"]).encode()):
                return self.fail(401, "bad or missing bridge token")

            url = urlsplit(self.path)
            path = unquote(url.path)  # checks run on what the API server will see
            if path == "/whois":
                ip = parse_qs(url.query).get("ip", [""])[-1]
                try:
                    body = json.dumps(whois(ip)).encode()
                except ValueError as e:
                    return self.fail(400, f"whois: {e}")
                except Exception as e:  # network, registry or parse error
                    return self.fail(502, f"whois {ip}: {type(e).__name__}: {e}")
                print(f"  whois {ip}", flush=True)
                self.send_response(200)
                self.cors()
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if path in ("/environment", "/background"):
                data, kind = (env_read(cfg["environment"]) if path == "/environment"
                              else env_read(cfg["background"], BG_TYPES, "background"))
                if data is None:
                    return self.fail(404, kind)
                self.send_response(200)
                self.send_header("Access-Control-Allow-Origin", self.headers["Origin"])
                self.send_header("Vary", "Origin")
                self.send_header("Content-Type", kind)
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.end_headers()
                self.wfile.write(data)
                return
            if path in ("/bridge", "/flows", "/contexts"):
                if path == "/flows" and not cfg["flows"]:
                    return self.fail(404, "flows: no context selected yet" if cfg["args"].flows
                                     else "flows are off: restart the bridge with --flows")
                if path == "/contexts":
                    body = json.dumps({"current": cfg["ctx_id"], "contexts": public_contexts(cfg)}).encode()
                elif path == "/flows":
                    try:
                        since = float(parse_qs(url.query).get("since", ["0"])[-1])
                    except ValueError:
                        since = 0
                    body = json.dumps(cfg["flows"].snapshot(since), separators=(",", ":")).encode()
                else:
                    body = json.dumps({"version": VERSION, "context": cfg["context"], "contextId": cfg["ctx_id"],
                                       "contexts": public_contexts(cfg), "secrets": cfg["secrets"],
                                       "exec": cfg["exec"], "write": cfg["write"], "all": cfg["args"].all,
                                       "flows": (cfg["flows"].mode if cfg["flows"] else
                                                 "pending" if cfg["args"].flows else "")}).encode()
                self.send_response(200)
                self.cors()
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if not re.match(r"^/(api|apis|version)(/|$)", path) or ".." in path or "%" in path:
                return self.fail(404, "not a Kubernetes API path")
            if not cfg["proxy_port"]:
                return self.fail(409, "no context selected: choose one in the page")
            if DENIED.search(path):
                return self.fail(403, "read-only bridge: exec, attach, port-forward and proxy are disabled")
            accept = self.headers.get("Accept", "application/json")
            if not cfg["secrets"] and re.search(r"/secrets(/|$)", path):
                include = [v.lower() for v in parse_qs(url.query).get("includeObject", [])]
                if "as=Table" not in accept or "object" in include:
                    return self.fail(403, "secret values are hidden: restart the bridge with --secrets to read them")
                accept = TABLE  # tables only: names, types and key counts, never the values
            self.forward(accept)

        def websocket(self):
            """Relay a pod exec WebSocket to kubectl proxy, byte for byte, after the checks."""
            protos = [p.strip() for p in self.headers.get("Sec-WebSocket-Protocol", "").split(",") if p.strip()]
            token = next((p[len(TOKEN_PROTO):] for p in protos if p.startswith(TOKEN_PROTO)), "")
            if not hmac.compare_digest(token.encode(), cfg["token"].encode()):
                return self.fail(401, "bad or missing bridge token")
            if not cfg["exec"]:
                return self.fail(403, "exec is disabled: restart the bridge with --exec")
            if not cfg["proxy_port"]:
                return self.fail(409, "no context selected")
            url = urlsplit(self.path)
            if "%" in url.path or not EXEC_PATH.match(url.path):
                return self.fail(403, "only pods/<name>/exec can be opened")
            upstream_protos = [p for p in protos if p.endswith("channel.k8s.io")]
            key = self.headers.get("Sec-WebSocket-Key", "")
            if not upstream_protos or not re.fullmatch(r"[A-Za-z0-9+/=]{16,64}", key):
                return self.fail(400, "bad WebSocket request")
            try:
                up = socket.create_connection(("127.0.0.1", cfg["proxy_port"]))
            except OSError as e:
                return self.fail(502, f"kubectl proxy: {e}")
            up.sendall((
                f"GET {self.path} HTTP/1.1\r\nHost: 127.0.0.1:{cfg['proxy_port']}\r\n"
                "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n"
                f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Protocol: {', '.join(upstream_protos)}\r\n\r\n"
            ).encode())
            print(f"exec {unquote(url.path).split('/')[4]}/{unquote(url.path).split('/')[6]}")
            self.close_connection = True
            client = self.connection

            def close_both():
                for s in (up, client):
                    try:
                        s.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass

            def downstream():  # API server → browser (handshake response included)
                try:
                    while True:
                        data = up.recv(65536)
                        if not data:
                            break
                        client.sendall(data)
                except OSError:
                    pass
                close_both()

            t = threading.Thread(target=downstream, daemon=True)
            t.start()
            try:  # browser → API server; rfile may already buffer the first frames
                while True:
                    data = self.rfile.read1(65536)
                    if not data:
                        break
                    up.sendall(data)
            except OSError:
                pass
            close_both()
            t.join(timeout=5)
            up.close()

        def do_POST(self):
            if urlsplit(self.path).path == "/context":
                return self.select_context()
            self.write("POST")

        def select_context(self):
            """Switch to another context of the kubeconfig files (allowed in read-only mode too)."""
            if not self.host_ok():
                return self.fail(403, "host not allowed")
            if not self.origin_ok():
                return self.fail(403, "origin not allowed")
            auth = self.headers.get("Authorization", "")
            if not hmac.compare_digest(auth.encode(), ("Bearer " + cfg["token"]).encode()):
                return self.fail(401, "bad or missing bridge token")
            try:
                length = int(self.headers.get("Content-Length") or 0)
                if length > 4096:
                    raise ValueError
                ctx_id = json.loads(self.rfile.read(length) or b"{}").get("id", "")
            except (ValueError, AttributeError):
                return self.fail(400, "expected {\"id\": \"<context>\"}")
            try:
                switch_context(cfg, ctx_id)
            except ValueError as e:
                return self.fail(404, str(e))
            except RuntimeError as e:
                return self.fail(502, str(e))
            body = json.dumps({"current": cfg["ctx_id"], "context": cfg["context"]}).encode()
            self.send_response(200)
            self.cors()
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_PUT(self):
            self.write("PUT")

        def do_PATCH(self):
            self.write("PATCH")

        def do_DELETE(self):
            self.write("DELETE")

        def write(self, method):
            """--write: change one object, after the same checks as reads plus a strict path and body check."""
            if not self.host_ok():
                return self.fail(403, "host not allowed")
            if not self.origin_ok():
                return self.fail(403, "origin not allowed")
            auth = self.headers.get("Authorization", "")
            if not hmac.compare_digest(auth.encode(), ("Bearer " + cfg["token"]).encode()):
                return self.fail(401, "bad or missing bridge token")
            if not cfg["write"]:
                return self.fail(403, "read-only bridge: restart it with --write to edit, scale, restart or delete")
            if not cfg["proxy_port"]:
                return self.fail(409, "no context selected")
            url = urlsplit(self.path)
            path = url.path
            if method == "POST":
                if "%" in path or ".." in path or not CREATE_PATH.match(path):
                    return self.fail(403, "the bridge only creates network policies")
            elif "%" in path or ".." in path or not OBJECT_PATH.match(path) or DENIED.search(path):
                return self.fail(403, "only one named object (or its /scale) can be changed")
            if not cfg["secrets"] and re.search(r"/secrets/", path):
                return self.fail(403, "secrets are read-only: restart the bridge with --write --secrets to change them")
            ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                return self.fail(400, "bad Content-Length")
            if length > MAX_BODY:
                return self.fail(413, "body too large")
            if method != "DELETE" and ctype not in WRITE_TYPES:
                return self.fail(415, "unsupported Content-Type")
            body = self.rfile.read(length) if length else None
            query = {k: v[-1] for k, v in parse_qs(url.query).items() if k in WRITE_QUERY}
            qs = "&".join(f"{k}={quote(v, safe='')}" for k, v in query.items())
            if query.get("dryRun") != "All":
                print(f"{method} {path}")
            self.forward("application/json", method, path + ("?" + qs if qs else ""), body, ctype or None)

        def forward(self, accept, method="GET", target=None, body=None, ctype=None):
            port = cfg["proxy_port"]
            if not port:
                return self.fail(409, "no context selected")
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=None)
            headers = {"Accept": accept}
            if ctype:
                headers["Content-Type"] = ctype
            try:
                conn.request(method, target or self.path, body=body, headers=headers)
                r = conn.getresponse()
                self.send_response(r.status)
                self.cors()
                self.send_header("Content-Type", r.getheader("Content-Type", "application/json"))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                while True:
                    chunk = r.read1(65536)
                    if not chunk:
                        break
                    self.wfile.write(chunk)
                    self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError, http.client.IncompleteRead):
                pass  # the page closed the stream (watch or logs stopped), or the context changed under it
            except (OSError, http.client.HTTPException) as e:
                try:
                    self.fail(502, f"kubectl proxy: {e}")
                except OSError:
                    pass
            finally:
                conn.close()

    return Handler


def main():
    # A Windows console or pipe may use a code page without ✓, ✗ or —: never crash on a character
    sys.stdout.reconfigure(line_buffering=True, errors="replace")
    sys.stderr.reconfigure(errors="replace")
    args = parse_args()
    if not shutil.which("kubectl"):
        sys.exit("kubectl not found in PATH")
    contexts = find_contexts(args)
    if not contexts:
        sys.exit("no kubeconfig context found (check --kubeconfig / KUBECONFIG)")
    # Start on the first --context, or on the only context; with several and none chosen, wait for the page
    first = contexts[0] if args.context or len(contexts) == 1 else None
    if args.flows_remove:
        if not first:
            sys.exit("--flows-remove: several contexts, say which one with --context")
        args.kc, args.ctx = first["file"], first["name"]
        flows_remove(args)
        return
    token = secrets.token_urlsafe(24)
    default_origins = set() if args.no_default_origin else {"https://duvoux.net", "https://www.duvoux.net"}
    origins = {*default_origins, *[o.rstrip("/") for o in args.origin]}
    if not origins:
        sys.exit("--no-default-origin: give the page that may use the bridge with --origin (e.g. http://localhost:4321)")
    cfg = {
        "token": token, "proxy_port": None, "proc": None, "secrets": args.secrets, "exec": args.exec,
        "write": args.write, "verbose": False, "flows": None, "args": args, "contexts": contexts,
        "ctx_id": "", "context": "", "switch_lock": threading.Lock(), "origins": origins,
        "hosts": {f"127.0.0.1:{args.port}", f"localhost:{args.port}"},
        "environment": env_path(args.environment, "k8s-explorer"),
        "background": env_path(args.background, "k8s-explorer", "background", BG_TYPES),
    }
    try:
        server = ThreadingHTTPServer(("127.0.0.1", args.port), make_handler(cfg))
    except OSError as e:
        sys.exit(f"port {args.port}: {e} (choose another one with --port)")
    server.daemon_threads = True
    if first:
        args.kc, args.ctx = first["file"], first["name"]
        try:
            cfg["proc"], cfg["proxy_port"] = start_proxy(args)
        except RuntimeError as e:
            sys.exit(str(e))
        cfg["ctx_id"], cfg["context"] = first["id"], first["name"]
        if args.flows:
            cfg["flows"] = Flows(args, cfg)
            try:
                cfg["flows"].start()
            except RuntimeError as e:
                sys.exit(str(e))

    def cleanup():
        if cfg["proc"]:
            cfg["proc"].terminate()
        if cfg["flows"]:
            cfg["flows"].stop()

    def stop(*_):
        cleanup()
        sys.exit(0)

    signal.signal(signal.SIGTERM, stop)
    if args.exit_on_stdin_eof:  # the app holds our stdin: when it quits or crashes, clean up (kubectl proxy, flows agent) and stop
        def watch():
            try:
                while sys.stdin.buffer.read(4096):
                    pass
            except (OSError, ValueError):
                pass
            try:
                cleanup()
            finally:
                os._exit(0)
        threading.Thread(target=watch, daemon=True).start()
    if len(contexts) > 1:
        print(f"{len(contexts)} contexts, switch in the page: " + ", ".join(c["id"] for c in contexts))
    print(f"k8s-bridge {VERSION} — context: {cfg['context'] or 'none yet, choose one in the page'} — "
          f"{'READ-WRITE (edit, scale, restart, delete)' if args.write else 'read-only'}"
          f"{' + exec (shell in pods)' if args.exec else ''}{' — secrets readable' if args.secrets else ''}")
    if args.write:
        print("Every change made from the page is printed below.")
    if cfg["flows"]:
        print(f"Network flows: {cfg['flows'].mode}" + (" (agent removed at Ctrl+C)" if cfg["flows"].installed else ""))
    links = ([PAGE] if default_origins else []) + [f"{o}/k8s" for o in sorted(origins - default_origins)]
    for i, page in enumerate(links):
        print(f"{'Open:' if i == 0 else '  or:'} {page}#bridge=127.0.0.1:{args.port}&token={token}")
    print(f"3D reflections: {cfg['environment']}" if cfg["environment"] else "3D reflections: the page's own image (--environment PATH to serve another)")
    if cfg["background"]:
        print(f"View background: {cfg['background']}")
    print("Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        cleanup()


if __name__ == "__main__":
    main()
