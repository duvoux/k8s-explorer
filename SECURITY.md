# Security model

The page runs in your browser. The bridge runs on your machine with **your** kubeconfig and **your**
rights. This file describes what each part can do, what it refuses, and what you trust when you use it.

## Who talks to whom

```
browser (page from duvoux.net, or your own build)
   │  HTTP / WebSocket to 127.0.0.1 only, Bearer token
   ▼
k8s-bridge.py (127.0.0.1:8790)
   │  kubectl proxy on a random local port (your kubeconfig)
   ▼
Kubernetes API server
```

Nothing goes through duvoux.net. The site serves static files only (HTML, JS, CSS, the bridge script). It
never receives your cluster's data, your kubeconfig or the bridge token.

## The bridge's guards

| Guard | Detail |
|---|---|
| Loopback only | It listens on 127.0.0.1 and answers only `Host: 127.0.0.1` or `localhost`. That blocks DNS rebinding. |
| One page origin | CORS answers only https://duvoux.net, plus each `--origin` you add. `--no-default-origin` drops duvoux.net. Other origins get a 403. |
| Token | A random token (`secrets.token_urlsafe(24)`) is printed at start and checked on every request with a constant-time comparison. The link carries it in the URL fragment (`#bridge=…&token=…`), which browsers never send to a server. The page keeps it in `sessionStorage` for the tab, then removes it from the address bar. |
| Read-only by default | Only GET requests pass. The `exec`, `attach`, `portforward` and `proxy` sub-resources are refused. |
| `--exec` | Adds one thing: a shell in a pod (WebSocket to `pods/<name>/exec`). |
| `--write` | Changes **one named object** at a time: PUT (edit), PATCH (scale, restart), DELETE on `<resource>/<name>`. It never touches a whole collection, so there is no `deletecollection`. The only objects it may create are NetworkPolicies and CiliumNetworkPolicies, for the flows view. Every change is printed in the bridge's terminal. |
| Secrets | Without `--secrets`, secrets are listed only as a table (name, type, number of keys). Their values never reach the page. |
| Request size | Bodies are capped at 4 MiB. |

## What you trust

1. **Your kubeconfig.** The bridge can never do more than `kubectl` can with your credentials. Use a
   read-only context or a ServiceAccount with limited RBAC if you want a second barrier.
2. **The page you open.** A page whose origin the bridge accepts can use the bridge, within the flags you
   gave it. The /k8s pages are static files on S3 behind CloudFront: no server-side code
   generates them, and no database or interface can change them, so there is no application to break into. Changing the page would take write
   access to the AWS account that hosts it, or a malicious npm dependency at build time. That is unlikely
   but not impossible. A modified page could then read what your bridge exposes: everything in read-only
   mode, and changes or shells if you passed `--write` or `--exec`. To remove that risk entirely, build
   the page from this repository and run the bridge with `--no-default-origin --origin
   http://localhost:4321`.
3. **The bridge script.** It is one readable file, using the Python standard library only. Check that the
   one you run matches this repository:
   `curl -s https://duvoux.net/k8s/k8s-bridge.py | shasum -a 256` against `SHA256SUMS`.

## What `--flows` installs

- **With Cilium:** nothing. The bridge itself runs `hubble observe` in the Cilium pods (`kubectl exec`, with
  your rights), even without `--exec`. The page never gets a shell.
- **Otherwise:** a DaemonSet `k8s-flows-agent` in a namespace `k8s-flows`, labelled
  `managed-by: k8s-bridge`.
  - The pod is **privileged** and uses the host network. It needs both to read conntrack and, in `ebpf`
    mode, to run bpftrace.
  - The image is `alpine:3.21` (change it with `--flows-image`). At start the pod installs `python3`, and
    `bpftrace` in `ebpf` mode, with `apk` from the Alpine mirrors. The agent's code is a Python script in a
    ConfigMap; you can read it in `k8s-bridge.py`.
  - It mounts no ServiceAccount token.
  - The bridge removes it at Ctrl+C. `--flows-remove` removes a leftover one.
  - Known limits: the image tag is not pinned by digest, and the packages are fetched at start. A
    prebuilt, pinned image would be better. Don't use `--flows` on a cluster where a privileged
    DaemonSet is not acceptable.

## Outbound calls

- The bridge makes **one** kind of outside call: a **whois** of a public IP address. It is sent only when
  you click that address in the flows view: RDAP through https://rdap.org, plus a reverse DNS lookup.
  Private addresses are never looked up.
- In the browser, the page connects only to its own origin and to the loopback. The
  Content-Security-Policy on duvoux.net/k8s says so: `connect-src 'self' http://127.0.0.1:*
  http://localhost:* ws://127.0.0.1:* ws://localhost:*`.

## What duvoux.net sees

- The standard CloudFront access logs: your IP address, user agent, and the paths you load (never the
  `#fragment`). They feed a private traffic statistics page.
- There is no analytics script, no cookie and no tracker on /k8s.
- duvoux.net loads its fonts from Google Fonts. A build from this repository doesn't: they are part of it.

## Reporting a problem

Open an issue, or for anything sensitive write to contact@duvoux.net.
