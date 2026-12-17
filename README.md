# k8s-explorer

A k9s-like Kubernetes explorer that runs in your browser and talks to your cluster through a small local
bridge. This is the code behind [duvoux.net/k8s](https://duvoux.net/k8s). It is published so you can read
it, build it and run it yourself.

**Try it without a cluster:** [duvoux.net/k8s#demo](https://duvoux.net/k8s#demo). The demo simulates a
cluster in your browser and has six problems to find. Nothing is installed, no bridge is needed, and every
change is lost when you reload.

![3D view of the demo cluster: nodes, pods and their state](docs/screenshots/3d.jpg)

| Health board | "Why?" analysis |
|---|---|
| ![Cluster health board: score, gauges and problems by priority](docs/screenshots/health.jpg) | ![Why view: a crashing deployment traced to its pod and its last logs](docs/screenshots/why.jpg) |
| **Network flows** | **Resource list** |
| ![Network flows between workloads, with the ones a NetworkPolicy refuses](docs/screenshots/flows.jpg) | ![Pod list with filters, status and restarts](docs/screenshots/list.jpg) |

Screenshots of the demo (fictitious data).

## What it does

- Live lists of every resource, CRDs included, with filters, labels, YAML, describe and events.
- Streamed, previous and timestamped logs; a shell in a pod (`--exec`).
- **"Why?" view**: a rule-based explanation of why a workload is unhealthy. It follows owner → pods →
  containers → events, then quotes the logs of the crashing container. No LLM is involved.
- **Health board**: problems ranked P1 to P4, with their impact and the fix.
- **Sphere and 3D views** of nodes, pods and services, with CPU and memory gauges (Babylon.js).
- **Network flows** (`--flows`): who talks to whom, with retransmits, drops and NetworkPolicy verdicts. It
  uses Hubble when Cilium runs. Otherwise it uses a small agent on each node: conntrack, plus dropped
  packets and TCP retransmits through eBPF. With `--write` it can block a flow, isolate a pod or set a
  bandwidth limit, and every change can be undone.
- Several kubeconfigs and contexts, switched from the page without restarting the bridge.
- Edit (dry run first, then a diff, then a confirmation), scale, restart and delete, with `--write`.

## Desktop app

**K8s Explorer** is the same explorer in its own window, with the bridge inside: no Python, no terminal, no
link to copy. You still need `kubectl`. Download it from the
[latest release](https://github.com/duvoux/k8s-explorer/releases/latest):

| System | File |
|---|---|
| macOS (Apple Silicon / Intel) | `k8s-explorer-macos-arm64.dmg` / `k8s-explorer-macos-amd64.dmg` |
| Windows (x64 / ARM) | `k8s-explorer-windows-amd64-setup.exe` / `k8s-explorer-windows-arm64-setup.exe` |
| Linux (x64) | `k8s-explorer-linux-amd64.deb` or `k8s-explorer-linux-amd64.AppImage` |
| Linux (ARM) | `k8s-explorer-linux-arm64.deb` |

It starts the bridge on a free port of 127.0.0.1 and opens the explorer already connected. With no options
it offers every context of your kubeconfig, read-only, and uses none until you pick one (unless there is only
one). Options on the app's command line go to the bridge:

```bash
open -a "K8s Explorer" --args --kubeconfig ~/.kube/dev --context dev --write   # macOS
"K8s Explorer.exe" --context dev --exec                                       # Windows
k8s-explorer --flows                                                          # Linux
```

The page gets no access to the app's native side (no Tauri permission): it talks to the bridge over HTTP and
WebSocket like in a browser, and the bridge accepts only the app's origin. When the app quits, even after a
crash, the bridge stops its `kubectl proxy`, removes the `--flows` agent it installed, and exits. On macOS
the app looks for `kubectl` (and your kubeconfig's exec helpers) in your login shell's PATH.

The app is not signed. On macOS, after copying it to Applications: `xattr -cr "/Applications/K8s Explorer.app"`
(or right click → Open). On Windows, SmartScreen asks once: More info → Run anyway. The code is in
[src-tauri/](src-tauri/).

## Run it

You need Python 3.8+ (standard library only) and `kubectl` in your PATH.

```bash
python3 public/k8s/k8s-bridge.py                 # read-only, your current kubeconfig
python3 public/k8s/k8s-bridge.py --write --exec  # allow changes and shells
python3 public/k8s/k8s-bridge.py --help
```

The bridge prints a link with a one-time token. Open it and the page connects.

### Standalone executable, no Python to install

Each [release](https://github.com/duvoux/k8s-explorer/releases/latest) has the bridge as a single file (Python inside; you still need `kubectl`)
for Linux, macOS and Windows, on amd64 and arm64: `k8s-bridge-<system>-<arch>`. It takes the same options as
the script. Each one is built by [the release workflow](.github/workflows/release.yml) from this repository and
started for real on its system before release ([scripts/smoke-bridge.py](scripts/smoke-bridge.py)).

```bash
chmod +x k8s-bridge-macos-arm64 && ./k8s-bridge-macos-arm64 --help
sha256sum -c SHA256SUMS --ignore-missing                       # from the same release
gh attestation verify k8s-bridge-macos-arm64 --repo duvoux/k8s-explorer
```

The files are not signed. On macOS, run `xattr -d com.apple.quarantine <file>` first (or right click → Open).
On Windows, SmartScreen asks once: More info → Run anyway.

### Your own build of the page, without duvoux.net

```bash
npm install
npm run build && npm run preview                     # serves the page on http://localhost:4321
python3 public/k8s/k8s-bridge.py --no-default-origin --origin http://localhost:4321
```

`--no-default-origin` makes the bridge refuse https://duvoux.net, so only your build can use it. It prints
a link to `http://localhost:4321/k8s#bridge=…`. The paths are the same as on duvoux.net: `/k8s` in French,
`/en/k8s` in English, `/es/k8s` in Spanish, and `/en/k8s/securite` for the security model.

### Check that the bridge is the one served by duvoux.net

```bash
curl -s https://duvoux.net/k8s/k8s-bridge.py | shasum -a 256
shasum -a 256 public/k8s/k8s-bridge.py        # also in SHA256SUMS
```

The page at duvoux.net/k8s shows the same fingerprint, and so does [its security page](https://duvoux.net/en/k8s/securite).

## Security

See [SECURITY.md](SECURITY.md) for the threat model: what the bridge allows, what it refuses, what
duvoux.net can and cannot see, and what `--flows` installs in your cluster.

## Layout

| Path | What |
|---|---|
| `public/k8s/k8s-bridge.py` | The bridge: a single file, Python standard library plus `kubectl` |
| `src/components/K8sExplorer.astro` | The page: connection, lists, detail views, keyboard shortcuts |
| `src/lib/k8s.ts` | Bridge client (REST, WebSocket for logs and shell), demo switch |
| `src/lib/k8sDiagnose.ts`, `k8sHealth.ts`, `k8sBoard.ts` | "Why?" view and health board |
| `src/lib/k8s3d.ts`, `k8s3dScene.ts`, `render3d.ts` | 3D view |
| `src/lib/k8sFlows.ts`, `k8sFlowsModel.ts` | Network flows view |
| `src/lib/k8sDemo.ts` | The simulated cluster of the demo |

On duvoux.net the same files sit inside the site, which is a private repository. They are copied here
byte for byte, so `public/k8s/k8s-bridge.py` has the same SHA-256 as the one the site serves.

## Status

This is a personal project, tested on kind and k3s clusters. It has no automated tests. Issues and pull
requests are welcome.

It owes a lot to [k9s](https://k9scli.io), [Headlamp](https://headlamp.dev) and
[Hubble](https://github.com/cilium/hubble), which came first and do many things better.

## License

MIT. See [LICENSE](LICENSE).
