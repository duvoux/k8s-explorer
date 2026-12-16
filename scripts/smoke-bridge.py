#!/usr/bin/env python3
"""Start test of a built bridge binary, run by the release workflow on every target before publishing.

    python3 scripts/smoke-bridge.py aws dist/aws-bridge      (needs moto: pip install "moto[server]")
    python3 scripts/smoke-bridge.py k8s dist/k8s-bridge      (needs kubectl in PATH; no cluster)

It starts the binary for real, reads the link it prints, then checks over HTTP that the bridge answers with
the token, refuses without it, refuses another page's origin and, for aws, refuses a read that hands out a
secret. No real cloud account or cluster is touched: aws talks to a local moto server, k8s to a kubeconfig
whose API server does not exist.
"""
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

sys.stdout.reconfigure(errors="replace")  # the bridge prints ✓ and —, a Windows code page may lack them
KIND, BIN = sys.argv[1], os.path.abspath(sys.argv[2])
PORT = 8799
ORIGIN = "https://duvoux.net"
procs = []


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_port(port, timeout=60):
    end = time.time() + timeout
    while time.time() < end:
        try:
            socket.create_connection(("127.0.0.1", port), timeout=1).close()
            return
        except OSError:
            time.sleep(0.3)
    raise SystemExit(f"nothing listens on {port} after {timeout}s")


def request(path, token=None, origin=ORIGIN, body=None):
    headers = {"Host": f"127.0.0.1:{PORT}", "Origin": origin, "Accept": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(f"http://127.0.0.1:{PORT}{path}", data=data, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


def check(name, ok, detail=""):
    print(f"{'ok  ' if ok else 'FAIL'} {name}" + (f": {detail[:300]}" if detail and not ok else ""), flush=True)
    if not ok:
        raise SystemExit(1)


def start_bridge(args, env):
    p = subprocess.Popen([BIN, "--port", str(PORT), *args], env=env, stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT, text=True)
    procs.append(p)
    out, token = [], None
    found = threading.Event()

    def read():
        nonlocal token
        for line in p.stdout:
            out.append(line.rstrip())
            print("  | " + line.rstrip(), flush=True)
            m = re.search(r"token=([\w-]+)", line)
            if m and not token:
                token = m[1]
                found.set()
        found.set()

    threading.Thread(target=read, daemon=True).start()
    found.wait(120)
    check("bridge printed its link with a token", bool(token), "\n".join(out))
    return token


def main():
    env = dict(os.environ)
    if KIND == "aws":
        moto = free_port()
        procs.append(subprocess.Popen([sys.executable, "-m", "moto.server", "-p", str(moto)],
                                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        wait_port(moto)
        env.update(AWS_ACCESS_KEY_ID="testing", AWS_SECRET_ACCESS_KEY="testing", AWS_DEFAULT_REGION="eu-west-3",
                   AWS_EC2_METADATA_DISABLED="true", AWS_CONFIG_FILE=os.devnull, AWS_SHARED_CREDENTIALS_FILE=os.devnull)
        env.pop("AWS_PROFILE", None)
        token = start_bridge(["--endpoint-url", f"http://127.0.0.1:{moto}", "--region", "eu-west-3"], env)
        code, body = request("/bridge", token)
        check("GET /bridge answers with the token", code == 200 and "123456789012" in body, f"{code} {body}")
        code, body = request("/call", token, body={"service": "ec2", "op": "DescribeVpcs", "region": "eu-west-3"})
        check("a read (ec2 DescribeVpcs) goes through boto3 and botocore's models", code == 200 and "Vpcs" in body,
              f"{code} {body}")
        code, body = request("/call", token, body={"service": "secretsmanager", "op": "GetSecretValue",
                                                   "region": "eu-west-3", "params": {"SecretId": "x"}})
        check("a read that hands out a secret is refused", code in (400, 403), f"{code} {body}")
        code, body = request("/write", token, body={"service": "ec2", "op": "StopInstances", "region": "eu-west-3",
                                                    "params": {"InstanceIds": ["i-0123456789abcdef0"]}})
        check("a change is refused without --write", code in (400, 403), f"{code} {body}")
        probe = "/bridge"
    else:
        tmp = tempfile.mkdtemp()
        kc = os.path.join(tmp, "kubeconfig")
        with open(kc, "w") as f:
            f.write("apiVersion: v1\nkind: Config\ncurrent-context: smoke\n"
                    "clusters: [{name: smoke, cluster: {server: 'https://127.0.0.1:1'}}]\n"
                    "users: [{name: smoke, user: {token: smoke}}]\n"
                    "contexts: [{name: smoke, context: {cluster: smoke, user: smoke}}]\n")
        env["KUBECONFIG"] = kc  # never the machine's own clusters
        token = start_bridge(["--kubeconfig", kc], env)
        code, body = request("/version", token)
        check("GET /version reaches kubectl proxy with the token", code not in (401, 403, 404), f"{code} {body}")
        code, body = request("/api/v1/namespaces/default/pods/x/exec", token)
        check("exec is refused without --exec", code in (400, 403), f"{code} {body}")
        probe = "/version"
    code, body = request(probe)
    check("refused without the token", code == 401, f"{code} {body}")
    code, body = request(probe, token, origin="https://evil.example")
    check("refused from another origin", code == 403, f"{code} {body}")
    print("smoke test passed", flush=True)


try:
    main()
finally:
    for p in procs:
        p.terminate()
    for p in procs:
        try:
            p.wait(10)
        except subprocess.TimeoutExpired:
            p.kill()
