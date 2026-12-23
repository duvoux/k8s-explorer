// /k8s flows view: who talks to whom (pods, services, nodes, the outside), how much, and what fails or is refused.
// Data: the bridge's /flows (k8s-bridge.py --flows: Hubble, or the k8s-flows agent reading conntrack, plus eBPF drops),
// matched against the cluster's objects and NetworkPolicies (k8sFlowsModel.ts). Drawn with the 3D scene, whose arcs
// carry the real traffic, plus a sortable table. With --write: block a flow, isolate a pod, limit a workload's
// bandwidth, and undo all of it.

import { escapeHtml, getJson, K8sError, send, toYaml, type Bridge, type BridgeInfo } from './k8s';
import type { Lang } from './k8sHealth';
import { podState } from './k8s3d';
import { legendHint, legendItem, LegendFilter } from './legendFilter';
import { controlRoom, glow, PAL3D, isLite, whenSized, savedQuality } from './render3d';
import type { Cluster3DScene, Flow3D, FlowVerdict, Node3D, Pick3D, Pod3D, Svc3D } from './k8s3dScene';
import {
  aggregate, detectCni, endLabel, fetchFlows, fmtBytes, isPrivate, PolicyEngine, Resolver, selects,
  type Cni, type Endpoint, type Flow, type FlowAgent, type FlowRecord,
} from './k8sFlowsModel';

type Obj = any;

const WHOIS_BOX = 'mt-1 border border-terminal-green/20 rounded p-2 text-terminal-white whitespace-pre-line';
/** A public address the bridge can look up (whois) */
const isPublic = (e?: Endpoint | null) => !!e && e.kind === 'ext' && !!e.ip && !isPrivate(e.ip)
  && !/^(127\.|169\.254\.|0\.|22[4-9]\.|23\d\.|2[45]\d\.)|^(::1?|ff..:.*)$/i.test(e.ip);

const L = {
  fr: {
    offTitle: 'Flux réseau : pour le trafic réel, relancez le pont avec --flows',
    offIntro: 'Sans --flows, cette vue montre ce que les NetworkPolicy autorisent, calculé dans la page à partir des objets, sans rien observer. Pour le trafic réel :',
    cmds: [
      ['--flows', 'auto, non intrusif : Hubble Relay si Cilium l’a (port-forward et CLI hubble sur votre machine), rien n’est installé ; sinon, vue statique seulement'],
      ['--flows --hubble-server hôte:4245', 'Hubble Relay déjà joignable : aucun droit Kubernetes en plus'],
      ['--flows hubble', 'kubectl exec dans les pods cilium-agent : droit pods/exec dans kube-system, autant que root sur les nœuds'],
      ['--flows conntrack', 'installe l’agent privilégié k8s-flows (conntrack de chaque nœud)'],
      ['--flows ebpf', 'agent conntrack + paquets jetés par le noyau (avec la raison) et retransmissions TCP, via bpftrace'],
      ['--flows --write', 'plus les actions : bloquer un flux, isoler un pod, limiter le débit'],
      ['--flows-remove', 'retire un agent resté en place (pont tué sans Ctrl+C)'],
    ],
    agentNote: 'Seuls --flows conntrack et ebpf installent quelque chose. L’agent est un DaemonSet privilégié (namespace k8s-flows, hostNetwork, image alpine qui installe python3, et bpftrace en mode ebpf, au démarrage). Il lit /proc/net/nf_conntrack de chaque nœud, active nf_conntrack_acct (compteurs d’octets, remis à 0 à l’arrêt) et écrit un résumé toutes les 5 s dans ses logs, que le pont lit. Il est supprimé au Ctrl+C du pont.',
    window: 'Fenêtre', windows: { '1m': '1 min', '5m': '5 min', '15m': '15 min' } as Record<string, string>,
    filterPh: 'texte  ns=x  port=80  proto=udp  verdict=dropped  node=x  policy=deny  !x',
    hideSys: 'masquer nœuds ↔ nœuds et l’API server', home: 'recentrer', full: 'plein écran',
    verdicts: { ok: 'ok', retrans: 'retransmissions', unreplied: 'sans réponse', dropped: 'paquets jetés', denied: 'refusé par une politique' } as Record<FlowVerdict, string>,
    cols: { client: 'client', svc: 'service', server: 'destination', port: 'port', conns: 'conn.', newc: 'nouv.', out: '↑ envoyé', in: '↓ reçu', rate: 'débit', errors: 'erreurs', policy: 'NetworkPolicy', verdict: 'état', last: 'vu' },
    colTips: { conns: 'connexions établies / suivies par conntrack', newc: 'nouvelles connexions dans la fenêtre', errors: 'sans réponse · paquets jetés · retransmissions', policy: 'ce que disent les NetworkPolicy (évaluées dans la page)' },
    mode: { conntrack: 'conntrack', ebpf: 'conntrack + eBPF', hubble: 'Hubble', relay: 'Hubble Relay', none: 'aucune capture' } as Record<string, string>,
    agents: (ok: number, n: number) => `${ok}/${n} agent(s)`, starting: 'démarrage de l’agent… (téléchargement de l’image et des paquets)',
    noAcct: 'compteurs d’octets indisponibles sur ce nœud (nf_conntrack_acct non modifiable)',
    count: (n: number, shown: number) => `${n} flux${shown < n ? ` (${shown} affichés en 3D)` : ''}`,
    noFlow: 'aucun flux dans cette fenêtre', pick: 'Cliquez un flux dans la table, ou un pod, un service, un nœud dans la scène.',
    focus: 'filtre :', clear: 'effacer', open: 'ouvrir dans la liste →',
    whois: { btn: 'whois', loading: 'whois en cours…', owner: 'propriétaire', net: 'réseau', range: 'plage', country: 'pays', abuse: 'abus', rdns: 'DNS inverse', reg: 'enregistré', changed: 'modifié', contacts: 'contacts', source: 'source', old: 'pont trop ancien : mettez à jour k8s-bridge.py pour le whois' },
    more: 'En savoir plus', cni: 'CNI', netpol: 'NetworkPolicy', bandwidth: 'limite de débit (annotations)',
    np: { yes: 'appliquées', no: 'NON appliquées', unknown: 'inconnu' } as Record<string, string>,
    bw: { yes: 'oui (plugin bandwidth)', egress: 'sortie seulement (bandwidth manager de Cilium)', no: 'non (pas de plugin bandwidth)', unknown: 'inconnu (plugin CNI bandwidth requis)' } as Record<string, string>,
    cniNote: 'Une NetworkPolicy n’a d’effet que si le CNI l’applique : Calico, Cilium, Antrea, kindnet récent (kube-network-policies)… mais pas Flannel seul ni l’ancien kindnet. La limite de débit (kubernetes.io/ingress-bandwidth, egress-bandwidth) exige le plugin CNI bandwidth (Calico l’a, kindnet non).',
    modeNote: {
      conntrack: 'conntrack ne voit pas les connexions refusées par une NetworkPolicy (le noyau ne les enregistre jamais) : relancez avec --flows ebpf pour voir les paquets jetés.',
      ebpf: 'Paquets jetés et retransmissions : bpftrace sur chaque nœud.',
      hubble: 'Hubble compte des événements (paquets), pas des octets.',
      relay: 'Hubble Relay compte des événements (paquets), pas des octets. Lu par un port-forward : rien n’est installé, aucun exec.',
      static: 'Vue statique : pour chaque charge de travail (un pod représentatif) et chaque port de service, ce que disent les NetworkPolicy. Rien n’est observé ; le CNI doit appliquer les politiques.',
    } as Record<string, string>,
    kindKernel: 'kind : tous les nœuds partagent le noyau de Docker, des paquets jetés d’autres conteneurs peuvent apparaître.',
    det: {
      conns: 'connexions', est: 'établies', tracked: 'suivies', newc: 'nouvelles', out: 'envoyé', in: 'reçu', rate: 'débit', unrep: 'sans réponse', drops: 'paquets jetés', retrans: 'retransmissions',
      nodes: 'vu sur', ingress: 'entrée', egress: 'sortie', open: 'ouverte (aucune politique ne sélectionne ce pod)', allow: 'autorisée par', deny: 'REFUSÉE : isolé par', na: '—',
      notEnforced: '⚠ refusé par les politiques mais du trafic passe : le CNI ne les applique pas ?', pkts: 'paquets', evts: 'événements',
    },
    act: {
      title: 'Agir', block: 'bloquer ce flux', isolateC: 'isoler le client', isolateS: 'isoler la destination', limitC: 'limiter le débit du client', limitS: 'limiter le débit de la destination',
      noWrite: 'Actions : relancez le pont avec --flows --write.', mine: 'Vos changements', none: 'aucun', remove: 'retirer', unisolate: 'lever l’isolement', unlimit: 'retirer la limite',
      apply: 'appliquer', cancel: 'annuler', dry: 'validé par le serveur (dry-run) ✓', dryFail: 'refusé par le serveur (dry-run) :',
      blockTitle: (c: string, s: string) => `Bloquer ${c} → ${s} ?`,
      blockIngress: 'NetworkPolicy sur la destination : elle autorise tout le monde sauf le client. Le client est reconnu par son label {l} : les autres pods de même label sont aussi bloqués.',
      blockEgress: 'NetworkPolicy sur le client : il garde le droit de sortir partout sauf vers {ip}.',
      blockExt: 'NetworkPolicy sur la destination : tout le monde sauf l’adresse {ip}.',
      blockCilium: 'CiliumNetworkPolicy avec une règle de refus (ingressDeny), limitée au port {p}.',
      noPodCidr: '⚠ CIDR des pods inconnus : le trafic venant de l’extérieur du cluster vers la destination sera aussi refusé.',
      already: '⚠ Déjà autorisé par {p} : les NetworkPolicy s’additionnent, une nouvelle politique ne retire pas une autorisation. Modifiez plutôt {p}.',
      isolated: '⚠ La destination n’avait aucune politique : elle devient isolée, seules les règles ci-dessous l’autorisent.',
      notEnforced: '⚠ Le CNI ({c}) n’applique pas les NetworkPolicy : sans effet ici.',
      cantBlock: 'Impossible : ni le client ni la destination ne sont des pods.', noLabels: 'Impossible : ce pod n’a pas de labels stables pour le désigner.',
      isoTitle: (p: string) => `Isoler ${p} ?`,
      isoText: 'Le pod reçoit le label k8s-flows.duvoux.net/isolated=true, et la NetworkPolicy ci-dessous (une par namespace) lui refuse tout trafic, entrant et sortant, DNS compris. Ses sondes peuvent échouer : il peut sortir des endpoints de ses services. Un pod recréé (rollout) n’est plus isolé.',
      limitTitle: (w: string) => `Limiter le débit de ${w} ?`,
      limitText: 'Annotations kubernetes.io/ingress-bandwidth et egress-bandwidth sur le modèle de pod : les pods sont recréés (rollout). Débit, par ex. 1M, 10M, 500K (bits/s) :',
      noOwner: 'Limite de débit : le pod doit appartenir à un deployment, statefulset ou daemonset.', badRate: 'débit invalide (ex. 10M)',
      bwWarn: '⚠ Le CNI ({c}) n’a pas le plugin bandwidth : l’annotation sera ignorée.',
      bwEgress: '⚠ Cilium ne limite que la sortie (egress-bandwidth), et seulement si son bandwidth manager est actif (cilium status) ; ingress-bandwidth est ignorée.',
      delTitle: (o: string) => `Retirer ${o} ?`, done: (o: string) => `fait : ${o}`,
    },
    srcObs: 'trafic observé', srcAllowed: 'ce que les politiques autorisent', staticOpen: 'aussi les accès sans politique',
    noPolicy: 'Aucune NetworkPolicy ne concerne ces accès : tout est autorisé. Cochez « aussi les accès sans politique » pour les lister.', noSource: 'Pas de trafic observable sans rien installer : {why}.', staticCount: 'accès',
    loading: 'chargement…', denied: 'non lisible avec vos droits :', down: 'pont injoignable : est-il toujours lancé ?',
  },
  en: {
    offTitle: 'Network flows: for real traffic, restart the bridge with --flows',
    offIntro: 'Without --flows, this view shows what the NetworkPolicies allow, computed in the page from the objects, without observing anything. For real traffic:',
    cmds: [
      ['--flows', 'auto, non-intrusive: Hubble Relay when Cilium has it (port-forward and the hubble CLI on your machine), nothing installed; otherwise the static view only'],
      ['--flows --hubble-server host:4245', 'Hubble Relay already reachable: no extra Kubernetes right'],
      ['--flows hubble', 'kubectl exec in the cilium-agent pods: pods/exec in kube-system, as much as root on the nodes'],
      ['--flows conntrack', 'installs the privileged k8s-flows agent (each node\'s conntrack)'],
      ['--flows ebpf', 'conntrack agent + packets dropped by the kernel (with the reason) and TCP retransmits, through bpftrace'],
      ['--flows --write', 'plus the actions: block a flow, isolate a pod, limit bandwidth'],
      ['--flows-remove', 'removes a leftover agent (bridge killed without Ctrl+C)'],
    ],
    agentNote: 'Only --flows conntrack and ebpf install anything. The agent is a privileged DaemonSet (namespace k8s-flows, hostNetwork, alpine image that installs python3, and bpftrace in ebpf mode, at start). It reads /proc/net/nf_conntrack on each node, turns on nf_conntrack_acct (byte counters, set back to 0 when it stops) and writes a summary to its logs every 5 s, which the bridge reads. It is deleted at the bridge’s Ctrl+C.',
    window: 'Window', windows: { '1m': '1 min', '5m': '5 min', '15m': '15 min' } as Record<string, string>,
    filterPh: 'text  ns=x  port=80  proto=udp  verdict=dropped  node=x  policy=deny  !x',
    hideSys: 'hide node ↔ node and API server traffic', home: 'recenter', full: 'full screen',
    verdicts: { ok: 'ok', retrans: 'retransmits', unreplied: 'no answer', dropped: 'dropped packets', denied: 'refused by a policy' } as Record<FlowVerdict, string>,
    cols: { client: 'client', svc: 'service', server: 'destination', port: 'port', conns: 'conn.', newc: 'new', out: '↑ sent', in: '↓ received', rate: 'rate', errors: 'errors', policy: 'NetworkPolicy', verdict: 'state', last: 'seen' },
    colTips: { conns: 'established / tracked connections (conntrack)', newc: 'new connections in the window', errors: 'no answer · dropped packets · retransmits', policy: 'what the NetworkPolicies say (evaluated in the page)' },
    mode: { conntrack: 'conntrack', ebpf: 'conntrack + eBPF', hubble: 'Hubble', relay: 'Hubble Relay', none: 'no capture' } as Record<string, string>,
    agents: (ok: number, n: number) => `${ok}/${n} agent(s)`, starting: 'agent starting… (pulling the image and packages)',
    noAcct: 'byte counters unavailable on this node (nf_conntrack_acct cannot be changed)',
    count: (n: number, shown: number) => `${n} flow(s)${shown < n ? ` (${shown} drawn in 3D)` : ''}`,
    noFlow: 'no flow in this window', pick: 'Click a flow in the table, or a pod, a service, a node in the scene.',
    focus: 'filter:', clear: 'clear', open: 'open in the list →',
    whois: { btn: 'whois', loading: 'looking up…', owner: 'owner', net: 'network', range: 'range', country: 'country', abuse: 'abuse', rdns: 'reverse DNS', reg: 'registered', changed: 'changed', contacts: 'contacts', source: 'source', old: 'bridge too old: update k8s-bridge.py for whois' },
    more: 'Learn more', cni: 'CNI', netpol: 'NetworkPolicy', bandwidth: 'bandwidth limit (annotations)',
    np: { yes: 'enforced', no: 'NOT enforced', unknown: 'unknown' } as Record<string, string>,
    bw: { yes: 'yes (bandwidth plugin)', egress: 'egress only (Cilium bandwidth manager)', no: 'no (no bandwidth plugin)', unknown: 'unknown (needs the bandwidth CNI plugin)' } as Record<string, string>,
    cniNote: 'A NetworkPolicy only works if the CNI enforces it: Calico, Cilium, Antrea, recent kindnet (kube-network-policies)… but not Flannel alone nor older kindnet. The bandwidth limit (kubernetes.io/ingress-bandwidth, egress-bandwidth) needs the bandwidth CNI plugin (Calico has it, kindnet does not).',
    modeNote: {
      conntrack: 'conntrack does not see connections refused by a NetworkPolicy (the kernel never records them): restart with --flows ebpf to see dropped packets.',
      ebpf: 'Dropped packets and retransmits: bpftrace on each node.',
      hubble: 'Hubble counts events (packets), not bytes.',
      relay: 'Hubble Relay counts events (packets), not bytes. Read through a port-forward: nothing installed, no exec.',
      static: 'Static view: for each workload (one representative pod) and each service port, what the NetworkPolicies say. Nothing is observed; the CNI must enforce the policies.',
    } as Record<string, string>,
    kindKernel: 'kind: every node shares Docker’s kernel, packets dropped by other containers may show up.',
    det: {
      conns: 'connections', est: 'established', tracked: 'tracked', newc: 'new', out: 'sent', in: 'received', rate: 'rate', unrep: 'no answer', drops: 'dropped packets', retrans: 'retransmits',
      nodes: 'seen on', ingress: 'ingress', egress: 'egress', open: 'open (no policy selects this pod)', allow: 'allowed by', deny: 'REFUSED: isolated by', na: '—',
      notEnforced: '⚠ refused by the policies yet traffic flows: the CNI does not enforce them?', pkts: 'packets', evts: 'events',
    },
    act: {
      title: 'Act', block: 'block this flow', isolateC: 'isolate the client', isolateS: 'isolate the destination', limitC: 'limit the client’s bandwidth', limitS: 'limit the destination’s bandwidth',
      noWrite: 'Actions: restart the bridge with --flows --write.', mine: 'Your changes', none: 'none', remove: 'remove', unisolate: 'lift isolation', unlimit: 'remove the limit',
      apply: 'apply', cancel: 'cancel', dry: 'accepted by the server (dry-run) ✓', dryFail: 'refused by the server (dry-run):',
      blockTitle: (c: string, s: string) => `Block ${c} → ${s}?`,
      blockIngress: 'NetworkPolicy on the destination: it allows everyone but the client. The client is matched by its label {l}: other pods with that label are blocked too.',
      blockEgress: 'NetworkPolicy on the client: it may still go anywhere except {ip}.',
      blockExt: 'NetworkPolicy on the destination: everyone except the address {ip}.',
      blockCilium: 'CiliumNetworkPolicy with a deny rule (ingressDeny), on port {p} only.',
      noPodCidr: '⚠ Pod CIDRs unknown: traffic from outside the cluster to the destination will be refused too.',
      already: '⚠ Already allowed by {p}: NetworkPolicies add up, a new policy cannot take an allowance away. Edit {p} instead.',
      isolated: '⚠ The destination had no policy: it becomes isolated, only the rules below allow it.',
      notEnforced: '⚠ The CNI ({c}) does not enforce NetworkPolicies: no effect here.',
      cantBlock: 'Not possible: neither the client nor the destination is a pod.', noLabels: 'Not possible: this pod has no stable labels to select it.',
      isoTitle: (p: string) => `Isolate ${p}?`,
      isoText: 'The pod gets the label k8s-flows.duvoux.net/isolated=true, and the NetworkPolicy below (one per namespace) refuses it all traffic, in and out, DNS included. Its probes may fail: it may leave its services’ endpoints. A recreated pod (rollout) is no longer isolated.',
      limitTitle: (w: string) => `Limit the bandwidth of ${w}?`,
      limitText: 'Annotations kubernetes.io/ingress-bandwidth and egress-bandwidth on the pod template: pods are recreated (rollout). Rate, e.g. 1M, 10M, 500K (bits/s):',
      noOwner: 'Bandwidth limit: the pod must belong to a deployment, statefulset or daemonset.', badRate: 'invalid rate (e.g. 10M)',
      bwWarn: '⚠ The CNI ({c}) has no bandwidth plugin: the annotation will be ignored.',
      bwEgress: '⚠ Cilium only limits egress (egress-bandwidth), and only when its bandwidth manager is on (cilium status); ingress-bandwidth is ignored.',
      delTitle: (o: string) => `Remove ${o}?`, done: (o: string) => `done: ${o}`,
    },
    srcObs: 'observed traffic', srcAllowed: 'what policies allow', staticOpen: 'also access with no policy',
    noPolicy: 'No NetworkPolicy applies to this access: everything is allowed. Tick “also access with no policy” to list it.', noSource: 'No traffic to observe without installing something: {why}.', staticCount: 'access',
    loading: 'loading…', denied: 'not readable with your rights:', down: 'bridge unreachable: is it still running?',
  },
  es: {
    offTitle: 'Flujos de red: para el tráfico real, reinicie el puente con --flows',
    offIntro: 'Sin --flows, esta vista muestra lo que permiten las NetworkPolicy, calculado en la página a partir de los objetos, sin observar nada. Para el tráfico real:',
    cmds: [
      ['--flows', 'auto, no intrusivo: Hubble Relay si Cilium lo tiene (port-forward y CLI hubble en su máquina), no se instala nada; si no, solo la vista estática'],
      ['--flows --hubble-server host:4245', 'Hubble Relay ya accesible: ningún permiso de Kubernetes adicional'],
      ['--flows hubble', 'kubectl exec en los pods cilium-agent: pods/exec en kube-system, tanto como root en los nodos'],
      ['--flows conntrack', 'instala el agente privilegiado k8s-flows (conntrack de cada nodo)'],
      ['--flows ebpf', 'agente conntrack + paquetes descartados por el kernel (con el motivo) y retransmisiones TCP, con bpftrace'],
      ['--flows --write', 'más las acciones: bloquear un flujo, aislar un pod, limitar el caudal'],
      ['--flows-remove', 'quita un agente que haya quedado (puente detenido sin Ctrl+C)'],
    ],
    agentNote: 'Solo --flows conntrack y ebpf instalan algo. El agente es un DaemonSet privilegiado (namespace k8s-flows, hostNetwork, imagen alpine que instala python3, y bpftrace en modo ebpf, al arrancar). Lee /proc/net/nf_conntrack de cada nodo, activa nf_conntrack_acct (contadores de bytes, vuelve a 0 al parar) y escribe un resumen cada 5 s en sus logs, que el puente lee. Se elimina con el Ctrl+C del puente.',
    window: 'Ventana', windows: { '1m': '1 min', '5m': '5 min', '15m': '15 min' } as Record<string, string>,
    filterPh: 'texto  ns=x  port=80  proto=udp  verdict=dropped  node=x  policy=deny  !x',
    hideSys: 'ocultar nodo ↔ nodo y el API server', home: 'recentrar', full: 'pantalla completa',
    verdicts: { ok: 'ok', retrans: 'retransmisiones', unreplied: 'sin respuesta', dropped: 'paquetes descartados', denied: 'rechazado por una política' } as Record<FlowVerdict, string>,
    cols: { client: 'cliente', svc: 'servicio', server: 'destino', port: 'puerto', conns: 'conex.', newc: 'nuevas', out: '↑ enviado', in: '↓ recibido', rate: 'caudal', errors: 'errores', policy: 'NetworkPolicy', verdict: 'estado', last: 'visto' },
    colTips: { conns: 'conexiones establecidas / seguidas por conntrack', newc: 'conexiones nuevas en la ventana', errors: 'sin respuesta · paquetes descartados · retransmisiones', policy: 'lo que dicen las NetworkPolicy (evaluadas en la página)' },
    mode: { conntrack: 'conntrack', ebpf: 'conntrack + eBPF', hubble: 'Hubble', relay: 'Hubble Relay', none: 'sin captura' } as Record<string, string>,
    agents: (ok: number, n: number) => `${ok}/${n} agente(s)`, starting: 'arrancando el agente… (descarga de la imagen y los paquetes)',
    noAcct: 'contadores de bytes no disponibles en este nodo (nf_conntrack_acct no modificable)',
    count: (n: number, shown: number) => `${n} flujo(s)${shown < n ? ` (${shown} en 3D)` : ''}`,
    noFlow: 'ningún flujo en esta ventana', pick: 'Haga clic en un flujo de la tabla, o en un pod, un servicio o un nodo de la escena.',
    focus: 'filtro:', clear: 'borrar', open: 'abrir en la lista →',
    whois: { btn: 'whois', loading: 'consultando…', owner: 'titular', net: 'red', range: 'rango', country: 'país', abuse: 'abusos', rdns: 'DNS inverso', reg: 'registrado', changed: 'modificado', contacts: 'contactos', source: 'fuente', old: 'puente demasiado antiguo: actualice k8s-bridge.py para el whois' },
    more: 'Más información', cni: 'CNI', netpol: 'NetworkPolicy', bandwidth: 'límite de caudal (anotaciones)',
    np: { yes: 'aplicadas', no: 'NO aplicadas', unknown: 'desconocido' } as Record<string, string>,
    bw: { yes: 'sí (plugin bandwidth)', egress: 'solo salida (bandwidth manager de Cilium)', no: 'no (sin plugin bandwidth)', unknown: 'desconocido (requiere el plugin CNI bandwidth)' } as Record<string, string>,
    cniNote: 'Una NetworkPolicy solo tiene efecto si el CNI la aplica: Calico, Cilium, Antrea, kindnet reciente (kube-network-policies)… pero no Flannel solo ni el kindnet antiguo. El límite de caudal (kubernetes.io/ingress-bandwidth, egress-bandwidth) requiere el plugin CNI bandwidth (Calico lo tiene, kindnet no).',
    modeNote: {
      conntrack: 'conntrack no ve las conexiones rechazadas por una NetworkPolicy (el kernel nunca las registra): reinicie con --flows ebpf para ver los paquetes descartados.',
      ebpf: 'Paquetes descartados y retransmisiones: bpftrace en cada nodo.',
      hubble: 'Hubble cuenta eventos (paquetes), no bytes.',
      relay: 'Hubble Relay cuenta eventos (paquetes), no bytes. Leído por un port-forward: no se instala nada, sin exec.',
      static: 'Vista estática: para cada carga de trabajo (un pod representativo) y cada puerto de servicio, lo que dicen las NetworkPolicy. No se observa nada; el CNI debe aplicar las políticas.',
    } as Record<string, string>,
    kindKernel: 'kind: todos los nodos comparten el kernel de Docker, pueden aparecer paquetes descartados de otros contenedores.',
    det: {
      conns: 'conexiones', est: 'establecidas', tracked: 'seguidas', newc: 'nuevas', out: 'enviado', in: 'recibido', rate: 'caudal', unrep: 'sin respuesta', drops: 'paquetes descartados', retrans: 'retransmisiones',
      nodes: 'visto en', ingress: 'entrada', egress: 'salida', open: 'abierta (ninguna política selecciona este pod)', allow: 'permitida por', deny: 'RECHAZADA: aislado por', na: '—',
      notEnforced: '⚠ rechazado por las políticas pero pasa tráfico: ¿el CNI no las aplica?', pkts: 'paquetes', evts: 'eventos',
    },
    act: {
      title: 'Actuar', block: 'bloquear este flujo', isolateC: 'aislar el cliente', isolateS: 'aislar el destino', limitC: 'limitar el caudal del cliente', limitS: 'limitar el caudal del destino',
      noWrite: 'Acciones: reinicie el puente con --flows --write.', mine: 'Sus cambios', none: 'ninguno', remove: 'quitar', unisolate: 'levantar el aislamiento', unlimit: 'quitar el límite',
      apply: 'aplicar', cancel: 'cancelar', dry: 'aceptado por el servidor (dry-run) ✓', dryFail: 'rechazado por el servidor (dry-run):',
      blockTitle: (c: string, s: string) => `¿Bloquear ${c} → ${s}?`,
      blockIngress: 'NetworkPolicy en el destino: permite a todos salvo al cliente. El cliente se reconoce por su label {l}: los demás pods con ese label también quedan bloqueados.',
      blockEgress: 'NetworkPolicy en el cliente: puede seguir saliendo a todas partes salvo a {ip}.',
      blockExt: 'NetworkPolicy en el destino: todos salvo la dirección {ip}.',
      blockCilium: 'CiliumNetworkPolicy con una regla de rechazo (ingressDeny), solo en el puerto {p}.',
      noPodCidr: '⚠ CIDR de los pods desconocidos: el tráfico desde fuera del clúster hacia el destino también se rechazará.',
      already: '⚠ Ya permitido por {p}: las NetworkPolicy se suman, una política nueva no quita un permiso. Modifique {p}.',
      isolated: '⚠ El destino no tenía ninguna política: queda aislado, solo lo permiten las reglas de abajo.',
      notEnforced: '⚠ El CNI ({c}) no aplica las NetworkPolicy: sin efecto aquí.',
      cantBlock: 'Imposible: ni el cliente ni el destino son pods.', noLabels: 'Imposible: este pod no tiene labels estables para designarlo.',
      isoTitle: (p: string) => `¿Aislar ${p}?`,
      isoText: 'El pod recibe el label k8s-flows.duvoux.net/isolated=true, y la NetworkPolicy de abajo (una por namespace) le rechaza todo el tráfico, de entrada y de salida, DNS incluido. Sus sondas pueden fallar: puede salir de los endpoints de sus servicios. Un pod recreado (rollout) ya no queda aislado.',
      limitTitle: (w: string) => `¿Limitar el caudal de ${w}?`,
      limitText: 'Anotaciones kubernetes.io/ingress-bandwidth y egress-bandwidth en la plantilla de pod: los pods se recrean (rollout). Caudal, p. ej. 1M, 10M, 500K (bits/s):',
      noOwner: 'Límite de caudal: el pod debe pertenecer a un deployment, statefulset o daemonset.', badRate: 'caudal no válido (p. ej. 10M)',
      bwWarn: '⚠ El CNI ({c}) no tiene el plugin bandwidth: la anotación se ignorará.',
      bwEgress: '⚠ Cilium solo limita la salida (egress-bandwidth), y solo si su bandwidth manager está activo (cilium status); ingress-bandwidth se ignora.',
      delTitle: (o: string) => `¿Quitar ${o}?`, done: (o: string) => `hecho: ${o}`,
    },
    srcObs: 'tráfico observado', srcAllowed: 'lo que permiten las políticas', staticOpen: 'también los accesos sin política',
    noPolicy: 'Ninguna NetworkPolicy afecta a estos accesos: todo está permitido. Marque «también los accesos sin política» para listarlos.', noSource: 'No hay tráfico observable sin instalar algo: {why}.', staticCount: 'accesos',
    loading: 'cargando…', denied: 'no legible con sus permisos:', down: 'puente inaccesible: ¿sigue en marcha?',
  },
};

const COLORS: Record<FlowVerdict, string> = { ok: PAL3D.link, retrans: PAL3D.warn, unreplied: PAL3D.pending, dropped: PAL3D.bad, denied: PAL3D.denied };
const SEVERITY: Record<FlowVerdict, number> = { denied: 0, dropped: 1, unreplied: 2, retrans: 3, ok: 4 };
const WINDOWS: Record<string, number> = { '1m': 60e3, '5m': 300e3, '15m': 900e3 };
const MAX_3D = 300;
const MANAGED = 'app.kubernetes.io/managed-by';
const MANAGER = 'k8s-flows-view';
const ISO = 'k8s-flows.duvoux.net/isolated';
const BW = ['kubernetes.io/ingress-bandwidth', 'kubernetes.io/egress-bandwidth'];
const VOLATILE = /^(pod-template-hash|controller-revision-hash|pod-template-generation|statefulset\.kubernetes\.io\/pod-name|apps\.kubernetes\.io\/pod-index|batch\.kubernetes\.io\/.*|job-name|controller-uid|k8s-flows\.duvoux\.net\/.*)$/;
const NP_API = '/apis/networking.k8s.io/v1';
const field = 'bg-black/40 border border-terminal-green/40 rounded px-1 py-0.5 text-terminal-white text-xs';
const btn = 'border border-terminal-green/40 text-terminal-green hover:bg-terminal-green/10 rounded px-2 py-0.5 text-xs';
const btnRed = 'border border-terminal-red/50 text-terminal-red hover:bg-terminal-red/10 rounded px-2 py-0.5 text-xs';

const fmt = (s: string, p: Record<string, string>) => s.replace(/\{(\w+)\}/g, (_, k) => p[k] ?? '');
const stable = (l: Record<string, string> | undefined) => Object.fromEntries(Object.entries(l ?? {}).filter(([k]) => !VOLATILE.test(k)));
/** One label that names the workload of a pod */
function identity(e: Endpoint): [string, string] | null {
  const l = stable(e.labels);
  for (const k of ['app.kubernetes.io/name', 'app', 'k8s-app', 'name', 'component']) if (l[k]) return [k, l[k]];
  const first = Object.entries(l)[0];
  return first ?? null;
}
function dnsName(...parts: string[]): string {
  const s = parts.join('-').toLowerCase().replace(/[^a-z0-9-]+/g, '-').replace(/-+/g, '-').replace(/^-|-$/g, '');
  if (s.length <= 63) return s;
  let h = 0;
  for (const c of s) h = (h * 31 + c.charCodeAt(0)) >>> 0;
  return `${s.slice(0, 55).replace(/-$/, '')}-${h.toString(36).slice(0, 6)}`;
}
/** Workload owning a pod: [apps/v1 resource, name] */
function ownerOf(p: Obj): [string, string] | null {
  const o = p?.metadata?.ownerReferences?.find((x: Obj) => x.controller);
  if (!o) return null;
  const hash = p.metadata.labels?.['pod-template-hash'];
  if (o.kind === 'ReplicaSet' && hash && o.name.endsWith(`-${hash}`)) return ['deployments', o.name.slice(0, -hash.length - 1)];
  if (o.kind === 'StatefulSet') return ['statefulsets', o.name];
  if (o.kind === 'DaemonSet') return ['daemonsets', o.name];
  return null;
}
const ago = (t: number, now: number) => {
  if (!t) return '';
  const s = Math.max(0, (now - t) / 1000);
  return s < 90 ? `${Math.round(s)}s` : `${Math.round(s / 60)}m`;
};

export interface FlowsViewOptions {
  lang: Lang;
  bridge: () => Bridge | null;
  info: () => BridgeInfo | null;
  onOpen: (kind: string, ns: string | undefined, name: string) => void;
}

interface Objs { pods: Obj[]; svcs: Obj[]; nodes: Obj[]; nss: Obj[]; nps: Obj[]; cnps: Obj[] | null; dss: Obj[]; denied: string[] }
type ColKey = keyof (typeof L)['fr']['cols'];

export class FlowsView {
  private T: (typeof L)['fr'];
  private vfilter!: LegendFilter<FlowVerdict>;
  private ns = '';
  private visible = false;
  private timer = 0;
  private ctl: AbortController | null = null;
  private busy = false;
  private records: FlowRecord[] = [];
  private lastNow = 0;
  private mode = '';
  private status = '';
  private message = '';
  private agents: FlowAgent[] = [];
  private objs: Objs | null = null;
  private objsAt = 0;
  private resolver: Resolver | null = null;
  private engine: PolicyEngine | null = null;
  private cni: Cni | null = null;
  private all: Flow[] = [];
  private shown: Flow[] = [];
  private selKey = '';
  private focus: { key: string; label: string; kind: string; ns?: string; name: string } | null = null;
  private sort: { col: ColKey; dir: number } = { col: 'rate', dir: -1 };
  private win = '5m';
  private hideSys = true;
  /** observed traffic, or what the policies allow (static, nothing observed) */
  private source: 'observed' | 'allowed' = 'observed';
  private showOpen = false;
  private scene: Cluster3DScene | null = null;
  private loading: Promise<void> | null = null;
  private lite = isLite(savedQuality());
  private q = <E extends HTMLElement>(s: string) => this.el.querySelector(s) as E;

  constructor(private el: HTMLElement, private o: FlowsViewOptions) {
    const T = (this.T = L[o.lang]);
    el.innerHTML = `
      <section data-off class="border border-terminal-green/30 rounded p-4 text-xs text-terminal-white space-y-2" hidden>
        <h3 class="text-terminal-green font-bold text-sm">${T.offTitle}</h3>
        <p>${T.offIntro}</p>
        <ul class="space-y-1">${T.cmds.map(([c, d]) => `<li><code class="bg-black/40 border border-terminal-green/20 rounded px-1 text-terminal-cyan">python3 k8s-bridge.py ${c}</code> <span class="text-terminal-dim">${d}</span></li>`).join('')}</ul>
        <p class="lk-skip text-terminal-dim">🔒 ${T.agentNote}</p>
        <p class="lk-skip text-terminal-dim">${T.cniNote}</p>
        <details class="lk-only lk-help"><summary>${T.more}</summary><p>${T.agentNote}</p><p>${T.cniNote}</p></details>
      </section>
      <section data-on hidden>
        <div class="lk-flowbar flex flex-wrap items-center gap-2 mb-2 text-xs">
          <span data-src class="text-terminal-cyan"></span>
          <select data-source class="${field}" hidden><option value="observed">${T.srcObs}</option><option value="allowed">${T.srcAllowed}</option></select>
          <label data-winl class="flex items-center gap-1 text-terminal-dim">${T.window}<select data-win class="${field}">${Object.keys(WINDOWS).map((w) => `<option value="${w}">${T.windows[w]}</option>`).join('')}</select></label>
          <input data-filter class="${field} w-96 max-w-full" placeholder="${escapeHtml(T.filterPh)}" autocomplete="off" spellcheck="false" />
          <label class="flex items-center gap-1 text-terminal-dim"><input data-sys type="checkbox" checked /> ${T.hideSys}</label>
          <label data-openl class="flex items-center gap-1 text-terminal-dim" hidden><input data-open type="checkbox" /> ${T.staticOpen}</label>
          <span data-focus class="text-terminal-yellow" hidden></span>
          <span data-count class="text-terminal-dim ml-auto"></span>
        </div>
        <p data-msg class="text-terminal-yellow text-xs mb-1" hidden></p>
        <div class="grid gap-3 items-start lg:grid-cols-[1fr_21rem]">
          <div data-stage class="relative border border-terminal-green/30 rounded overflow-hidden bg-black">
            <canvas data-canvas tabindex="0" aria-label="3D flows" class="block w-full outline-none touch-none" style="height: 50vh"></canvas>
            <div data-tip class="pointer-events-none absolute z-10 max-w-xs bg-gray-900/95 border border-terminal-green/30 rounded px-2 py-1 text-xs text-terminal-white whitespace-pre-line" hidden></div>
            <p data-status class="absolute left-2 bottom-2 right-2 text-xs text-terminal-dim"></p>
            <div class="absolute right-2 top-2 flex gap-1">
              <button data-act="home" type="button" class="${btn} bg-black/60"><span class="lk-skip">⌂ </span><span class="lk-cap">${T.home}</span></button>
              <button data-act="full" type="button" class="${btn} bg-black/60"><span class="lk-skip">⛶ </span><span class="lk-cap">${T.full}</span></button>
            </div>
          </div>
          <aside class="space-y-2 text-xs">
            <ul data-vlegend class="space-y-0.5 text-terminal-white">${(Object.keys(COLORS) as FlowVerdict[]).map((v) => legendItem(v, `<span class="inline-block w-3 h-1.5 rounded" style="background:${COLORS[v]}${glow(COLORS[v])}"></span>`, T.verdicts[v])).join('')}${legendHint(o.lang)}
              <li class="flex items-center gap-1"><span class="inline-block w-2.5 h-2.5 rotate-45" style="background:${PAL3D.ext}"></span>ext</li></ul>
            <div data-cni class="lk-info border border-terminal-green/20 rounded p-2 text-terminal-white whitespace-pre-wrap"></div>
            <div data-info class="lk-info border border-terminal-green/20 rounded p-2 text-terminal-white whitespace-pre-wrap max-h-[38vh] overflow-auto">${T.pick}</div>
            <div data-mine class="lk-info border border-terminal-green/20 rounded p-2 text-terminal-white"></div>
          </aside>
        </div>
        <div class="border border-terminal-green/30 rounded overflow-auto mt-3" style="max-height: 42vh">
          <table class="lk-rows w-full text-left text-xs whitespace-nowrap">
            <thead data-thead class="sticky top-0 bg-terminal-bg text-terminal-yellow"></thead>
            <tbody data-tbody></tbody>
          </table>
        </div>
      </section>
      <dialog data-dlg class="bg-gray-950 text-terminal-white border border-terminal-green/40 rounded p-4 font-mono text-xs w-[min(48rem,95vw)] backdrop:bg-black/60">
        <form method="dialog" class="space-y-3">
          <p data-dlg-title class="text-sm text-terminal-green font-bold"></p>
          <p data-dlg-text class="whitespace-pre-wrap"></p>
          <label data-dlg-label class="flex items-center gap-2 text-terminal-dim" hidden><input data-dlg-input class="${field}" autocomplete="off" spellcheck="false" /></label>
          <pre data-dlg-yaml class="max-h-[45vh] overflow-auto bg-black/40 border border-terminal-green/20 rounded p-2 text-terminal-white" hidden></pre>
          <p data-dlg-check class="whitespace-pre-wrap"></p>
          <div class="flex flex-row-reverse justify-start gap-2">
            <button data-dlg-ok value="ok" class="${btn}"></button>
            <button value="cancel" class="${btn}" formnovalidate>${T.act.cancel}</button>
          </div>
        </form>
      </dialog>`;

    this.vfilter = new LegendFilter<FlowVerdict>(this.q('[data-vlegend]'), 'k8s-flows-verdicts', Object.keys(COLORS) as FlowVerdict[], () => this.recompute());
    const winSel = this.q<HTMLSelectElement>('[data-win]');
    winSel.value = this.win;
    winSel.addEventListener('change', () => { this.win = winSel.value; this.recompute(); });
    this.q<HTMLInputElement>('[data-filter]').addEventListener('input', () => this.recompute());
    this.q<HTMLSelectElement>('[data-source]').addEventListener('change', (e) => {
      this.source = (e.target as HTMLSelectElement).value as 'observed' | 'allowed';
      this.selKey = '';
      this.recompute();
    });
    this.q<HTMLInputElement>('[data-open]').addEventListener('change', (e) => { this.showOpen = (e.target as HTMLInputElement).checked; this.recompute(); });
    this.q<HTMLInputElement>('[data-sys]').addEventListener('change', (e) => { this.hideSys = (e.target as HTMLInputElement).checked; this.recompute(); });
    this.q('[data-thead]').addEventListener('click', (e) => {
      const th = (e.target as HTMLElement).closest('th[data-col]') as HTMLElement | null;
      if (!th) return;
      const c = th.dataset.col as ColKey;
      this.sort = this.sort.col === c ? { col: c, dir: -this.sort.dir } : { col: c, dir: ['client', 'svc', 'server', 'port', 'policy'].includes(c) ? 1 : -1 };
      this.renderTable();
    });
    this.q('[data-tbody]').addEventListener('click', (e) => {
      const tr = (e.target as HTMLElement).closest('tr[data-key]') as HTMLElement | null;
      if (tr) this.selectFlow(tr.dataset.key!);
    });
    el.addEventListener('click', (e) => {
      const b = (e.target as HTMLElement).closest('[data-act]') as HTMLElement | null;
      if (!b) return;
      void this.action(b.dataset.act!, b.dataset.arg);
    });
    document.addEventListener('fullscreenchange', () => {
      this.q('[data-canvas]').style.height = document.fullscreenElement === this.q('[data-stage]') ? '100vh' : '50vh';
    });
  }

  // ── Lifecycle ──
  show(ns: string) {
    if (ns !== this.ns) { this.ns = ns; this.focus = null; }
    this.visible = true;
    // Without --flows the view still works: what the NetworkPolicies allow, from the objects alone
    const on = !!this.o.info()?.flows;
    this.q('[data-off]').hidden = on;
    this.q('[data-on]').hidden = false;
    clearInterval(this.timer);
    this.ensureScene().then(() => { if (this.visible) this.scene?.start(); this.recompute(); });
    void this.poll();
    this.timer = window.setInterval(() => { if (this.visible && !document.hidden) void this.poll(); }, 5000);
  }

  hide() {
    this.visible = false;
    clearInterval(this.timer);
    this.ctl?.abort();
    this.scene?.stop();
    (this.q('[data-tip]')).hidden = true;
  }

  /** Bridge changed (reconnect): forget everything */
  reset() {
    this.records = [];
    this.lastNow = 0;
    this.objs = null;
    this.objsAt = 0;
    this.selKey = '';
    this.focus = null;
  }

  private ensureScene(): Promise<void> {
    if (this.scene) return Promise.resolve();
    if (this.loading) return this.loading;
    const st = this.q('[data-status]');
    const gl = document.createElement('canvas').getContext('webgl2') ?? document.createElement('canvas').getContext('webgl');
    if (!gl) return Promise.resolve();
    st.textContent = this.T.loading;
    this.loading = whenSized(this.q<HTMLCanvasElement>('[data-canvas]')).then(() => import('./k8s3dScene')).then(({ createClusterScene }) => {
      this.lite = isLite(savedQuality());
      this.scene = createClusterScene(this.q<HTMLCanvasElement>('[data-canvas]'), {
        flows: true,
        lite: this.lite.lite,
        reducedMotion: matchMedia('(prefers-reduced-motion: reduce)').matches,
        envUrl: '/k8s/3d/studio.env',
        onHover: (p, x, y) => this.hover(p, x, y),
        onSelect: (p) => this.pick(p),
      });
      st.textContent = '';
    }).catch((e) => { st.textContent = (e as Error).message; });
    return this.loading;
  }

  // ── Data ──
  private async poll() {
    const b = this.o.bridge();
    if (!b || this.busy) return;
    this.busy = true;
    this.ctl?.abort();
    const ctl = (this.ctl = new AbortController());
    try {
      if (this.o.info()?.flows) {
        const snap = await fetchFlows(b, this.lastNow, ctl.signal);
        this.mode = snap.mode; this.status = snap.status; this.message = snap.message; this.agents = snap.agents;
        this.records.push(...snap.records);
        this.lastNow = Math.max(this.lastNow, ...snap.records.map((r) => r.t * 1000));
        const cut = snap.now - snap.keep * 1000;
        this.records = this.records.filter((r) => r.t * 1000 >= cut);
      } else {
        this.mode = 'none'; this.status = 'off'; this.message = ''; this.agents = [];
      }
      if (!this.objs || Date.now() - this.objsAt > 15000) await this.loadObjects(b, ctl.signal);
      if (!ctl.signal.aborted) this.recompute();
    } catch (e) {
      if (!ctl.signal.aborted) this.setMsg(e instanceof K8sError ? e.message : this.T.down);
    } finally {
      if (this.ctl === ctl) this.busy = false;
    }
  }

  private async loadObjects(b: Bridge, signal: AbortSignal) {
    const denied: string[] = [];
    const list = async (label: string, path: string, optional = false): Promise<Obj[] | null> => {
      try {
        return (await getJson<{ items: Obj[] }>(b, path.includes('?') ? path : `${path}?limit=5000`, 'application/json', signal)).items ?? [];
      } catch (e) {
        if (signal.aborted || !(e instanceof K8sError) || e.status === 401) throw e;
        if (!optional || e.status === 403) denied.push(label);
        return null;
      }
    };
    const [pods, svcs, nodes, nss, nps, dss] = await Promise.all([
      list('pods', '/api/v1/pods'), list('services', '/api/v1/services'), list('nodes', '/api/v1/nodes'),
      list('namespaces', '/api/v1/namespaces'), list('networkpolicies', `${NP_API}/networkpolicies`), list('daemonsets', '/apis/apps/v1/daemonsets', true),
    ]);
    // Cilium only: its policies made by this page, and its node addresses
    const cilium = (dss ?? []).some((d) => d.metadata.name === 'cilium');
    const [cnps, cnodes] = cilium ? await Promise.all([
      list('ciliumnetworkpolicies', `/apis/cilium.io/v2/ciliumnetworkpolicies?labelSelector=${encodeURIComponent(`${MANAGED}=${MANAGER}`)}`, true),
      list('ciliumnodes', '/apis/cilium.io/v2/ciliumnodes', true),
    ]) : [null, null];
    if (signal.aborted) return;
    this.objs = { pods: pods ?? [], svcs: svcs ?? [], nodes: nodes ?? [], nss: nss ?? [], nps: nps ?? [], cnps, dss: dss ?? [], denied };
    this.objsAt = Date.now();
    this.resolver = new Resolver(this.objs.pods, this.objs.svcs, this.objs.nodes, cnodes ?? []);
    this.engine = new PolicyEngine(this.objs.nps, this.objs.nss);
    this.cni = detectCni(this.objs.dss, cnps ? ['ciliumnetworkpolicies.cilium.io'] : []);
    this.renderCni();
    this.renderMine();
  }

  private flashUntil = 0;

  private setMsg(text: string, force = false) {
    if (!force && Date.now() < this.flashUntil) return;
    const m = this.q('[data-msg]');
    m.textContent = text;
    m.hidden = !text;
  }

  // ── Flows: aggregate, evaluate, filter ──
  private recompute() {
    if (!this.resolver || !this.engine) { this.renderSource(); return; }
    const stat = this.isStatic();
    this.q('[data-source]').hidden = this.mode === 'none' || !this.o.info()?.flows;
    this.q('[data-off]').hidden = !!this.o.info()?.flows && this.mode !== 'none';
    this.q('[data-winl]').hidden = stat;
    this.q('[data-openl]').hidden = !stat;
    this.renderCni();
    const now = this.records.length ? Math.max(...this.records.map((r) => r.t * 1000)) : Date.now();
    const flows = stat ? this.staticFlows() : aggregate(this.records, now - WINDOWS[this.win], now + 1, this.resolver);
    const enforced = this.cni?.netpol !== 'no';
    for (const f of stat ? [] : flows) {
      f.policy = this.engine.evaluate(f);
      const refused = f.policy.ingress === 'deny' || f.policy.egress === 'deny';
      if (refused && enforced && (f.verdict === 'dropped' || f.verdict === 'unreplied' || f.verdict === 'retrans')) f.verdict = 'denied';
    }
    this.all = flows;
    const kept = flows.filter((f) => this.keep(f));
    const counts: Partial<Record<FlowVerdict, number>> = {};
    for (const f of kept) counts[f.verdict] = (counts[f.verdict] ?? 0) + 1;
    this.vfilter.paint(counts);
    // Legend filter: only the flows with the chosen verdicts
    this.shown = this.vfilter.active ? kept.filter((f) => this.vfilter.shows(f.verdict)) : kept;
    this.renderSource();
    this.renderTable();
    this.renderWorld();
    if (this.selKey) this.renderDetail();
  }

  /** No traffic source (or the user asked): show what the policies allow instead of what was observed */
  private isStatic(): boolean {
    return !this.o.info()?.flows || this.mode === 'none' || this.source === 'allowed';
  }

  /** Hubble counts packet events, not bytes */
  private events(): boolean {
    return this.mode === 'hubble' || this.mode === 'relay';
  }

  /**
   * Static flows: every client workload (one representative pod each) → every service port → each backend workload,
   * with the NetworkPolicy verdict. By default only the access some policy is about (isolated client or backend).
   */
  private staticFlows(): Flow[] {
    const r = this.resolver!, objs = this.objs!, eng = this.engine!;
    const reps = new Map<string, Endpoint>();
    for (const p of objs.pods) {
      if (p.status?.phase !== 'Running' || !p.status?.podIP || p.spec?.hostNetwork) continue;
      const o = ownerOf(p);
      const k = `${p.metadata.namespace}/${o ? o.join('/') : p.metadata.name}`;
      if (reps.has(k)) continue;
      const e = r.get(p.status.podIP);
      if (e.kind === 'pod') reps.set(k, e);
    }
    const sys = (ns?: string) => /^kube-|^k8s-flows$|^local-path-storage$/.test(ns ?? '');
    const clients = [...reps.values()].filter((e) => !this.hideSys || !sys(e.ns));
    const out: Flow[] = [];
    const now = Date.now();
    for (const s of objs.svcs) {
      const sel = s.spec?.selector;
      if (!sel || !Object.keys(sel).length || !s.spec.clusterIP || s.spec.clusterIP === 'None') continue;
      if (this.hideSys && sys(s.metadata.namespace)) continue;
      const svc = r.get(s.spec.clusterIP);
      if (svc.kind !== 'svc') continue;
      const backs = clients.filter((e) => e.ns === s.metadata.namespace && selects({ matchLabels: sel }, e.labels));
      for (const sp of s.spec.ports ?? []) {
        const proto = String(sp.protocol ?? 'TCP').toLowerCase();
        for (const b of backs) {
          const named = typeof sp.targetPort === 'string'
            ? (b.obj?.spec?.containers ?? []).flatMap((c: Obj) => c.ports ?? []).find((cp: Obj) => cp.name === sp.targetPort)?.containerPort
            : null;
          const tp: number = typeof sp.targetPort === 'number' ? sp.targetPort : named ?? sp.port;
          for (const c of clients) {
            if (c.key === b.key) continue;
            const f: Flow = {
              key: `static|${c.key}|${svc.key}|${b.key}|${tp}`, proto, client: c, svc, server: b, port: sp.port, serverPort: tp,
              tracked: 0, established: 0, newConns: 0, pktsOut: 0, bytesOut: 0, pktsIn: 0, bytesIn: 0, unreplied: 0, drops: 0, retrans: 0,
              reasons: new Map(), first: now, last: now, nodes: new Set(b.node ? [b.node] : []), rate: 0, policy: null, verdict: 'ok',
            };
            f.policy = eng.evaluate(f);
            if (!this.showOpen && !f.policy.isolating.length) continue;
            if (f.policy.ingress === 'deny' || f.policy.egress === 'deny') f.verdict = 'denied';
            out.push(f);
            if (out.length >= 20000) return out;
          }
        }
      }
    }
    return out;
  }

  private keep(f: Flow): boolean {
    const ends = [f.client, f.svc, f.server].filter(Boolean) as Endpoint[];
    if (this.ns && !ends.some((e) => e.ns === this.ns)) return false;
    if (this.hideSys && ((f.client.kind !== 'pod' && f.server.kind !== 'pod' && f.svc == null) || (f.svc?.ns === 'default' && f.svc?.name === 'kubernetes' && f.client.kind !== 'pod'))) return false;
    if (this.focus && !ends.some((e) => e.key === this.focus!.key) && !(this.focus.kind === 'node' && f.nodes.has(this.focus.name))) return false;
    const text = this.q<HTMLInputElement>('[data-filter]').value.trim().toLowerCase();
    if (!text) return true;
    const hay = ends.map((e) => `${endLabel(e)} ${e.ip}`).join(' ').toLowerCase();
    return text.split(/\s+/).every((tok) => {
      const neg = tok.startsWith('!');
      const t = neg ? tok.slice(1) : tok;
      if (!t) return true;
      const m = /^(ns|port|proto|verdict|node|policy)=(.*)$/.exec(t);
      let ok: boolean;
      if (!m) ok = hay.includes(t);
      else {
        const [, k, v] = m;
        const vs = v.split('|');
        ok = k === 'ns' ? ends.some((e) => vs.includes(e.ns ?? ''))
          : k === 'port' ? vs.includes(String(f.port)) || vs.includes(String(f.serverPort))
          : k === 'proto' ? vs.includes(f.proto.toLowerCase())
          : k === 'verdict' ? vs.includes(f.verdict)
          : k === 'node' ? vs.some((x) => [...f.nodes].some((n) => n.toLowerCase().includes(x)))
          : vs.some((x) => f.policy?.ingress === x || f.policy?.egress === x);
      }
      return neg ? !ok : ok;
    });
  }

  // ── Rendering ──
  private renderSource() {
    const T = this.T;
    const ok = this.agents.filter((a) => a.ready && a.last > Date.now() - 30000).length;
    const stat = this.isStatic();
    const cniTxt = this.cni ? ` · ${T.cni} ${this.cni.name}` : '';
    this.q('[data-src]').textContent = stat ? `⇄ ${T.srcAllowed}${cniTxt}`
      : `⇄ ${T.mode[this.mode] ?? this.mode} · ${T.agents(ok, this.agents.length)}${cniTxt}`;
    const msgs: string[] = [];
    if (this.mode === 'none' && this.message) msgs.push(T.noSource.replace('{why}', this.message));
    else if (this.o.info()?.flows && this.status !== 'running' && this.mode !== 'none') msgs.push(this.message || T.starting);
    if (stat && this.resolver && !this.all.length && !this.showOpen) msgs.push(T.noPolicy);
    for (const a of this.agents) if (a.error && a.ready) msgs.push(`${a.node}: ${a.error}`);
    if (!this.events() && this.agents.some((a) => a.acct === false)) msgs.push(T.noAcct);
    if (this.objs?.denied.length) msgs.push(`${T.denied} ${this.objs.denied.join(', ')}`);
    this.setMsg(msgs.join(' · '));
    const f = this.q('[data-focus]');
    f.hidden = !this.focus;
    if (this.focus) f.innerHTML = `${T.focus} ${escapeHtml(this.focus.label)} <button type="button" data-act="unfocus" class="${btn}">✕ ${T.clear}</button>`;
  }

  private renderCni() {
    const T = this.T, c = this.cni;
    if (!c) return;
    const isKind = this.objs?.nodes.some((n) => String(n.spec?.providerID ?? '').startsWith('kind://'));
    const notes = [`${T.modeNote[this.isStatic() ? 'static' : this.mode] ?? ''}${this.mode === 'ebpf' && isKind ? ` ${T.kindKernel}` : ''}`, T.cniNote].filter(Boolean);
    const opened = this.q('[data-cni]').querySelector('details')?.open;
    this.q('[data-cni]').innerHTML = [
      `<b class="text-terminal-yellow">${T.cni}</b> ${escapeHtml(c.name)}`,
      `${T.netpol} : <span class="${c.netpol === 'yes' ? 'text-terminal-green' : c.netpol === 'no' ? 'text-terminal-red' : 'text-terminal-yellow'}">${T.np[c.netpol]}</span>`,
      `${T.bandwidth} : <span class="${c.bandwidth === 'yes' ? 'text-terminal-green' : c.bandwidth === 'no' ? 'text-terminal-red' : 'text-terminal-yellow'}">${T.bw[c.bandwidth]}</span>`,
      ...(controlRoom() ? [`<details class="lk-help"${opened ? ' open' : ''}><summary>${T.more}</summary>${notes.map((n) => `<p>${escapeHtml(n)}</p>`).join('')}</details>`]
        : notes.map((n) => `<span class="text-terminal-dim">${escapeHtml(n)}</span>`)),
    ].join('\n');
  }

  private cell(f: Flow, c: ColKey): { text: string; sort: number | string; cls?: string; title?: string } {
    const T = this.T;
    const bytes = f.bytesOut + f.bytesIn > 0 || !this.events();
    switch (c) {
      case 'client': return { text: endLabel(f.client), sort: endLabel(f.client), title: f.client.ip };
      case 'svc': return { text: f.svc ? endLabel(f.svc) : '', sort: f.svc ? endLabel(f.svc) : '~', title: f.svc?.ip };
      case 'server': return { text: endLabel(f.server), sort: endLabel(f.server), title: f.server.ip };
      case 'port': return { text: `${f.port}${f.serverPort !== f.port ? `→${f.serverPort}` : ''}/${f.proto}`, sort: f.port };
      case 'conns': return { text: this.events() ? '' : `${f.established}/${f.tracked}`, sort: f.tracked };
      case 'newc': return { text: f.newConns ? String(f.newConns) : '', sort: f.newConns };
      case 'out': return { text: bytes ? (f.bytesOut ? fmtBytes(f.bytesOut) : '') : f.pktsOut ? `${f.pktsOut} ${T.det.evts}` : '', sort: f.bytesOut || f.pktsOut };
      case 'in': return { text: bytes ? (f.bytesIn ? fmtBytes(f.bytesIn) : '') : f.pktsIn ? `${f.pktsIn} ${T.det.evts}` : '', sort: f.bytesIn || f.pktsIn };
      case 'rate': return { text: f.rate ? (bytes ? `${fmtBytes(f.rate)}/s` : `${f.rate.toFixed(1)}/s`) : '', sort: f.rate };
      case 'errors': {
        const e = [f.unreplied ? `∅${f.unreplied}` : '', f.drops ? `✖${f.drops}` : '', f.retrans ? `↻${f.retrans}` : ''].filter(Boolean).join(' ');
        return { text: e, sort: f.drops * 1e6 + f.unreplied * 1e3 + f.retrans, cls: f.drops ? 'text-terminal-red' : e ? 'text-terminal-yellow' : '', title: [...f.reasons].map(([r, n]) => `${r}: ${n}`).join('\n') };
      }
      case 'policy': {
        const p = f.policy;
        if (!p) return { text: '', sort: 3 };
        const deny = p.ingress === 'deny' || p.egress === 'deny';
        const allow = p.ingress === 'allow' || p.egress === 'allow';
        return {
          text: deny ? `✖ ${p.isolating.join(', ')}` : allow ? `✓ ${p.allowing.join(', ')}` : p.ingress === 'open' || p.egress === 'open' ? '—' : '',
          sort: deny ? 0 : allow ? 1 : 2, cls: deny ? 'text-terminal-red' : allow ? 'text-terminal-green' : 'text-terminal-dim',
        };
      }
      case 'verdict': return { text: T.verdicts[f.verdict], sort: SEVERITY[f.verdict], cls: '' };
      case 'last': return { text: ago(f.last, this.lastNow), sort: f.last };
    }
  }

  private renderTable() {
    const T = this.T;
    const STATIC_COLS: ColKey[] = ['client', 'svc', 'server', 'port', 'policy', 'verdict'];
    const cols = this.isStatic() ? STATIC_COLS : Object.keys(T.cols) as ColKey[];
    const tips = T.colTips as Record<string, string>;
    this.q('[data-thead]').innerHTML = `<tr>${cols.map((c) =>
      `<th data-col="${c}" class="cursor-pointer select-none" title="${escapeHtml(tips[c] ?? '')}">${escapeHtml(T.cols[c])}${this.sort.col === c ? (this.sort.dir > 0 ? ' ↑' : ' ↓') : ''}</th>`).join('')}</tr>`;
    const { col, dir } = this.sort;
    const rows = this.shown.map((f) => ({ f, k: this.cell(f, col).sort }))
      .sort((a, b) => (typeof a.k === 'number' && typeof b.k === 'number' ? a.k - b.k : String(a.k).localeCompare(String(b.k))) * dir || b.f.rate - a.f.rate)
      .slice(0, 1000);
    this.q('[data-tbody]').innerHTML = rows.length ? rows.map(({ f }) => `<tr data-key="${escapeHtml(f.key)}" class="${f.key === this.selKey ? 'sel' : ''}">${cols.map((c) => {
      const x = this.cell(f, c);
      const style = c === 'verdict' ? (controlRoom() ? ` data-verdict="${f.verdict}"` : ` style="color:${COLORS[f.verdict]}"`) : '';
      return `<td data-c="${escapeHtml(T.cols[c])}" class="${x.cls ?? ''}"${style}${x.title ? ` title="${escapeHtml(x.title)}"` : ''}>${escapeHtml(x.text)}</td>`;
    }).join('')}</tr>`).join('') : `<tr><td colspan="${cols.length}" class="text-terminal-dim">${T.noFlow}</td></tr>`;
    this.q('[data-count]').textContent = this.isStatic() ? `${this.shown.length} ${T.staticCount}${this.shown.length > MAX_3D ? ` (${MAX_3D} 3D)` : ''}`
      : T.count(this.shown.length, Math.min(this.shown.length, MAX_3D));
  }

  /** The 3D world: node platforms, the pods taking part in the shown flows, their services, outside addresses */
  private renderWorld() {
    if (!this.scene || !this.objs) return;
    const top = [...this.shown].sort((a, b) => SEVERITY[a.verdict] - SEVERITY[b.verdict] || b.rate - a.rate).slice(0, MAX_3D);
    const pods = new Map<string, Pod3D>(), svcs = new Map<string, Svc3D>();
    const end = (e: Endpoint): Flow3D['from'] | null => {
      if (e.kind === 'pod') {
        const id = e.key.slice(4);
        if (!pods.has(id)) {
          const st = podState(e.obj);
          pods.set(id, { id, ns: e.ns!, name: e.name, node: e.node ?? null, state: st.state, sort: `${e.ns}|${e.name}`, h: 1, data: e });
        }
        return { kind: 'pod', id };
      }
      if (e.kind === 'node') return { kind: 'node', id: e.name };
      if (e.key.startsWith('unknown:')) return null;
      if (!svcs.has(e.key)) svcs.set(e.key, { id: e.key, ns: e.ns ?? '', name: e.kind === 'ext' ? `${e.name}${isPrivate(e.name) ? '' : ' 🌐'}` : e.name, pods: [], data: e, ext: e.kind === 'ext' });
      return { kind: 'svc', id: e.key };
    };
    const max = Math.max(1e-9, ...top.map((f) => f.rate));
    const flows: Flow3D[] = [];
    for (const f of top) {
      const rate = f.rate > 0 ? Math.log1p((9 * f.rate) / max) / Math.log1p(9) : 0;
      const a = end(f.client), b = end(f.server);
      if (f.svc) {
        const s = end(f.svc);
        if (a && s) flows.push({ id: `${f.key}#a`, from: a, to: s, rate, verdict: f.verdict });
        if (s && b) {
          flows.push({ id: `${f.key}#b`, from: s, to: b, rate, verdict: f.verdict });
          if (b.kind === 'pod') svcs.get(f.svc.key)!.pods.push({ id: b.id, ready: true });
        }
      } else if (a && b) flows.push({ id: `${f.key}#a`, from: a, to: b, rate, verdict: f.verdict });
    }
    const nodes: Node3D[] = this.objs.nodes.map((n) => ({
      name: n.metadata.name, state: 'ok', cpu: null, mem: null,
      sub: `${[...pods.values()].filter((p) => p.node === n.metadata.name).length} pod(s)`, data: { n },
    }));
    this.scene.update({ nodes, pods: [...pods.values()], svcs: [...svcs.values()], flows, waiting: '—' });
    this.scene.focusFlows(this.selKey ? [`${this.selKey}#a`, `${this.selKey}#b`] : null);
  }

  // ── Selection ──
  private selectFlow(key: string) {
    this.selKey = this.selKey === key ? '' : key;
    for (const tr of this.el.querySelectorAll<HTMLElement>('tr[data-key]')) tr.classList.toggle('sel', tr.dataset.key === this.selKey);
    this.scene?.focusFlows(this.selKey ? [`${this.selKey}#a`, `${this.selKey}#b`] : null);
    this.renderDetail();
  }

  private pick(p: Pick3D) {
    if (!p) return;
    const e = p.kind === 'pod' ? (p.pod.data as Endpoint) : p.kind === 'svc' ? (p.svc.data as Endpoint) : null;
    this.focus = e ? { key: e.key, label: endLabel(e), kind: e.kind, ns: e.ns, name: e.name }
      : p.kind === 'node' ? { key: `node:${p.node.name}`, label: `node/${p.node.name}`, kind: 'node', name: p.node.name } : null;
    this.selKey = '';
    this.recompute();
    this.q('[data-info]').innerHTML = this.focus && this.focus.kind !== 'ext'
      ? `${escapeHtml(this.focus.label)}\n\n<button type="button" data-act="open" class="${btn}">${this.T.open}</button>`
      : escapeHtml(this.focus?.label ?? this.T.pick) + (isPublic(e) ? `\n\n${this.whoisBtn(e!.ip)}<div data-whois></div>` : '');
    this.refillWhois();
  }

  private hover(p: Pick3D, x: number, y: number) {
    const tip = this.q('[data-tip]');
    if (!p) { tip.hidden = true; return; }
    const key = p.kind === 'pod' ? (p.pod.data as Endpoint).key : p.kind === 'svc' ? (p.svc.data as Endpoint).key : `node:${p.node.name}`;
    const label = p.kind === 'pod' ? `${p.pod.ns}/${p.pod.name}` : p.kind === 'svc' ? endLabel(p.svc.data as Endpoint) : `node/${p.node.name}`;
    const mine = this.shown.filter((f) => [f.client, f.svc, f.server].some((e) => e?.key === key));
    const bytes = mine.reduce((a, f) => a + f.bytesOut + f.bytesIn, 0);
    const bad = mine.filter((f) => f.verdict !== 'ok').length;
    tip.textContent = `${label}\n${mine.length} flux · ${fmtBytes(bytes)}${bad ? ` · ⚠ ${bad}` : ''}`;
    tip.style.left = `${Math.max(0, Math.min(x + 14, this.q('[data-canvas]').clientWidth - 280))}px`;
    tip.style.top = `${y + 14}px`;
    tip.hidden = false;
  }

  private renderDetail() {
    const T = this.T, D = T.det;
    const f = this.all.find((x) => x.key === this.selKey);
    const info = this.q('[data-info]');
    if (!f) { info.textContent = T.pick; return; }
    const bytes = f.bytesOut + f.bytesIn > 0 || !this.events();
    const vol = (b: number, p: number) => (bytes ? `${fmtBytes(b)} (${p} ${D.pkts})` : `${p} ${D.evts}`);
    const pol = (dir: 'ingress' | 'egress') => {
      const v = f.policy?.[dir] ?? 'n/a';
      const names = v === 'allow' ? f.policy!.allowing : v === 'deny' ? f.policy!.isolating : [];
      return `${D[dir]} : ${v === 'open' ? D.open : v === 'allow' ? `${D.allow} ${names.join(', ')}` : v === 'deny' ? `${D.deny} ${names.join(', ')}` : D.na}`;
    };
    const refused = f.policy && (f.policy.ingress === 'deny' || f.policy.egress === 'deny');
    const lines = [
      `<b ${controlRoom() ? `data-verdict="${f.verdict}"` : `style="color:${COLORS[f.verdict]}"`}>${escapeHtml(T.verdicts[f.verdict])}</b>`,
      escapeHtml(`${endLabel(f.client)} → ${f.svc ? `${endLabel(f.svc)} → ` : ''}${endLabel(f.server)}`),
      [f.client, f.server].some(isPublic) ? `<span class="flex flex-wrap gap-1">${[f.client, f.server].filter(isPublic).map((x) => this.whoisBtn(x.ip)).join('')}</span><div data-whois></div>` : '',
      escapeHtml(`${f.port}${f.serverPort !== f.port ? `→${f.serverPort}` : ''}/${f.proto} · ${D.nodes} ${[...f.nodes].join(', ')}`),
      this.events() ? '' : escapeHtml(`${D.conns} : ${f.established} ${D.est} / ${f.tracked} ${D.tracked} · ${f.newConns} ${D.newc}`),
      escapeHtml(`↑ ${D.out} ${vol(f.bytesOut, f.pktsOut)} · ↓ ${D.in} ${vol(f.bytesIn, f.pktsIn)}`),
      f.rate ? escapeHtml(`${D.rate} : ${bytes ? `${fmtBytes(f.rate)}/s` : `${f.rate.toFixed(1)}/s`}`) : '',
      f.unreplied ? escapeHtml(`∅ ${D.unrep} : ${f.unreplied}`) : '',
      f.drops ? `<span class="text-terminal-red">${escapeHtml(`✖ ${D.drops} : ${f.drops} (${[...f.reasons].map(([r, n]) => `${r} ×${n}`).join(', ')})`)}</span>` : '',
      f.retrans ? escapeHtml(`↻ ${D.retrans} : ${f.retrans}`) : '',
      `<b class="text-terminal-yellow">NetworkPolicy</b>`,
      escapeHtml(pol('ingress')), escapeHtml(pol('egress')),
      refused && f.verdict === 'ok' && (f.bytesIn > 0 || f.pktsIn > 0) ? `<span class="text-terminal-yellow">${escapeHtml(D.notEnforced)}</span>` : '',
      `<b class="text-terminal-yellow">${T.act.title}</b>`,
      this.actionsHtml(f),
    ];
    info.innerHTML = lines.filter(Boolean).join('\n');
    this.refillWhois();
  }

  private whoisBtn(ip: string) {
    return `<button type="button" data-act="whois" data-arg="${escapeHtml(ip)}" class="${btn}"><span class="lk-skip">🔎 </span>${this.T.whois.btn} ${escapeHtml(ip)}</button>`;
  }

  /** Who owns a public address: the bridge asks RDAP (the registries' whois) and the reverse DNS */
  private whoisIp = '';
  private whoisHtml = new Map<string, string>();
  /** The detail is redrawn with each refresh: put the last answer back */
  private refillWhois() {
    const box = this.q('[data-info]').querySelector<HTMLElement>('[data-whois]');
    const h = this.whoisHtml.get(this.whoisIp);
    const here = this.q('[data-info]').querySelector(`[data-act="whois"][data-arg="${CSS.escape(this.whoisIp)}"]`);
    if (box && h && here) { box.className = WHOIS_BOX; box.innerHTML = h; }
  }

  private async whois(ip: string) {
    const W = this.T.whois;
    const box = this.q('[data-info]').querySelector<HTMLElement>('[data-whois]');
    const b = this.o.bridge();
    if (!box || !b) return;
    this.whoisIp = ip;
    if (this.whoisHtml.has(ip)) { this.refillWhois(); return; }
    box.className = WHOIS_BOX;
    box.textContent = `${ip} : ${W.loading}`;
    try {
      const d = await getJson<any>(b, `/whois?ip=${encodeURIComponent(ip)}`);
      const row = (k: string, v: string) => (v ? `<span class="text-terminal-dim">${escapeHtml(k)}</span> ${escapeHtml(v)}` : '');
      box.innerHTML = [
        `<b class="text-terminal-cyan">${escapeHtml(d.ip)}</b>${d.rdns ? ` · ${escapeHtml(d.rdns)}` : ''}`,
        row(W.owner, d.owner), row(W.net, [d.name, d.handle !== d.name ? d.handle : '', d.type].filter(Boolean).join(' · ')),
        row(W.range, [d.range, ...(d.cidrs ?? [])].filter(Boolean).join(' · ')),
        row(W.country, d.country), row('', d.address), row(W.abuse, d.abuse),
        row(W.reg, [d.registered, d.changed && d.changed !== d.registered ? `${W.changed} ${d.changed}` : ''].filter(Boolean).join(' · ')),
        ...(d.remarks ?? []).filter(Boolean).map((x: string) => `<span class="text-terminal-dim">${escapeHtml(x)}</span>`),
        d.source ? `<span class="text-terminal-dim">${W.source}</span> <span class="break-all">${escapeHtml(d.source)}</span>` : '',
      ].filter(Boolean).join('\n');
      this.whoisHtml.set(ip, box.innerHTML);
      this.refillWhois();
    } catch (e) {
      const m = (e as Error).message;
      box.innerHTML = `<span class="text-terminal-red">${escapeHtml(/not a Kubernetes API path|404/.test(m) ? W.old : m)}</span>`;
    }
  }

  private actionsHtml(f: Flow): string {
    const A = this.T.act;
    if (!this.o.info()?.write) return `<span class="text-terminal-dim">${escapeHtml(A.noWrite)}</span>`;
    const b: string[] = [];
    if (f.client.kind === 'pod' || f.server.kind === 'pod') b.push(`<button type="button" data-act="block" class="${btnRed}">⊘ ${A.block}</button>`);
    if (f.client.kind === 'pod') b.push(`<button type="button" data-act="isolate" data-arg="client" class="${btnRed}">▣ ${A.isolateC}</button>`);
    if (f.server.kind === 'pod') b.push(`<button type="button" data-act="isolate" data-arg="server" class="${btnRed}">▣ ${A.isolateS}</button>`);
    if (f.client.kind === 'pod' && ownerOf(f.client.obj)) b.push(`<button type="button" data-act="limit" data-arg="client" class="${btn}">◔ ${A.limitC}</button>`);
    if (f.server.kind === 'pod' && ownerOf(f.server.obj)) b.push(`<button type="button" data-act="limit" data-arg="server" class="${btn}">◔ ${A.limitS}</button>`);
    return `<span class="flex flex-wrap gap-1">${b.join('')}</span>`;
  }

  /** What this page created: its network policies, isolated pods, bandwidth-limited workloads */
  private renderMine() {
    const A = this.T.act;
    const o = this.objs;
    if (!o) return;
    const items: string[] = [];
    const del = (act: string, arg: string, label: string, text: string) =>
      `<li class="flex items-center gap-2"><span class="flex-1 truncate" title="${escapeHtml(text)}">${escapeHtml(text)}</span><button type="button" data-act="${act}" data-arg="${escapeHtml(arg)}" class="${btn}">${escapeHtml(label)}</button></li>`;
    for (const p of o.nps) if (p.metadata.labels?.[MANAGED] === MANAGER) items.push(del('unpolicy', `np|${p.metadata.namespace}|${p.metadata.name}`, A.remove, `netpol ${p.metadata.namespace}/${p.metadata.name}`));
    for (const p of o.cnps ?? []) items.push(del('unpolicy', `cnp|${p.metadata.namespace}|${p.metadata.name}`, A.remove, `cnp ${p.metadata.namespace}/${p.metadata.name}`));
    for (const p of o.pods) if (p.metadata.labels?.[ISO] === 'true') items.push(del('unisolate', `${p.metadata.namespace}|${p.metadata.name}`, A.unisolate, `pod ${p.metadata.namespace}/${p.metadata.name}`));
    const limited = new Set<string>();
    for (const p of o.pods) {
      const ann = p.metadata.annotations ?? {};
      const w = ownerOf(p);
      if (w && BW.some((k) => ann[k])) limited.add(`${p.metadata.namespace}|${w[0]}|${w[1]}|${ann[BW[0]] ?? ann[BW[1]]}`);
    }
    for (const l of limited) {
      const [ns, kind, name, rate] = l.split('|');
      items.push(del('unlimit', `${ns}|${kind}|${name}`, A.unlimit, `${kind}/${name} (${ns}) ≤ ${rate}`));
    }
    this.q('[data-mine]').innerHTML = `<b class="text-terminal-yellow">${A.mine}</b>${items.length ? `<ul class="space-y-1 mt-1">${items.join('')}</ul>` : ` <span class="text-terminal-dim">${A.none}</span>`}`;
  }

  // ── Dialog ──
  private ask(o: { title: string; text: string; yaml?: string; check?: string; checkBad?: boolean; input?: string; ok: string }): Promise<string | null> {
    const d = this.q<HTMLDialogElement>('[data-dlg]');
    this.q('[data-dlg-title]').textContent = o.title;
    this.q('[data-dlg-text]').textContent = o.text;
    const y = this.q('[data-dlg-yaml]');
    y.hidden = !o.yaml;
    y.textContent = o.yaml ?? '';
    const c = this.q('[data-dlg-check]');
    c.textContent = o.check ?? '';
    c.className = `whitespace-pre-wrap ${o.checkBad ? 'text-terminal-red' : 'text-terminal-green'}`;
    const lab = this.q('[data-dlg-label]'), inp = this.q<HTMLInputElement>('[data-dlg-input]');
    lab.hidden = o.input == null;
    inp.value = o.input ?? '';
    const ok = this.q<HTMLButtonElement>('[data-dlg-ok]');
    ok.textContent = o.ok;
    ok.disabled = !!o.checkBad;
    d.returnValue = '';
    d.showModal();
    if (o.input != null) inp.focus();
    return new Promise((res) => d.addEventListener('close', () => res(d.returnValue === 'ok' ? inp.value.trim() : null), { once: true }));
  }

  private flash(text: string, ok = true) {
    this.setMsg(text, true);
    this.flashUntil = Date.now() + 6000;
    this.q('[data-msg]').className = `${ok ? 'text-terminal-green' : 'text-terminal-red'} text-xs mb-1`;
    setTimeout(() => { this.q('[data-msg]').className = 'text-terminal-yellow text-xs mb-1'; this.renderSource(); }, 6000);
  }

  /** Server-side dry-run of a creation, then the confirmed creation */
  private async create(path: string, obj: Obj, title: string, text: string): Promise<boolean> {
    const b = this.o.bridge()!;
    let check = this.T.act.dry, bad = false;
    try { await send(b, 'POST', `${path}?dryRun=All`, JSON.stringify(obj), 'application/json'); } catch (e) { check = `${this.T.act.dryFail} ${(e as Error).message}`; bad = true; }
    if (await this.ask({ title, text, yaml: toYaml(obj), check, checkBad: bad, ok: this.T.act.apply }) === null) return false;
    await send(b, 'POST', path, JSON.stringify(obj), 'application/json');
    return true;
  }

  // ── Actions ──
  private async action(act: string, arg?: string) {
    const b = this.o.bridge();
    if (!b) return;
    const T = this.T;
    try {
      if (act === 'whois' && arg) { await this.whois(arg); return; }
      if (act === 'home') this.scene?.home();
      else if (act === 'full') {
        const st = this.q('[data-stage]');
        if (document.fullscreenElement === st) await document.exitFullscreen(); else await st.requestFullscreen?.();
      } else if (act === 'unfocus') { this.focus = null; this.recompute(); this.q('[data-info]').textContent = T.pick; }
      else if (act === 'open' && this.focus) {
        const k = { pod: 'Pod', svc: 'Service', node: 'Node' }[this.focus.kind];
        if (k) this.o.onOpen(k, this.focus.ns, this.focus.name);
      } else if (act === 'block') await this.block();
      else if (act === 'isolate') await this.isolate(arg as 'client' | 'server');
      else if (act === 'limit') await this.limit(arg as 'client' | 'server');
      else if (act === 'unpolicy') {
        const [kind, ns, name] = arg!.split('|');
        const label = `${kind === 'np' ? 'networkpolicy' : 'ciliumnetworkpolicy'} ${ns}/${name}`;
        if (await this.ask({ title: T.act.delTitle(label), text: '', ok: T.act.remove }) === null) return;
        await send(b, 'DELETE', kind === 'np' ? `${NP_API}/namespaces/${ns}/networkpolicies/${name}` : `/apis/cilium.io/v2/namespaces/${ns}/ciliumnetworkpolicies/${name}`);
        this.flash(T.act.done(label));
      } else if (act === 'unisolate') {
        const [ns, name] = arg!.split('|');
        if (await this.ask({ title: T.act.delTitle(`${ISO} (${ns}/${name})`), text: '', ok: T.act.unisolate }) === null) return;
        await send(b, 'PATCH', `/api/v1/namespaces/${ns}/pods/${name}`, JSON.stringify({ metadata: { labels: { [ISO]: null } } }), 'application/merge-patch+json');
        // last isolated pod of the namespace: its policy goes too
        const others = this.objs!.pods.filter((p) => p.metadata.namespace === ns && p.metadata.name !== name && p.metadata.labels?.[ISO] === 'true');
        if (!others.length && this.objs!.nps.some((p) => p.metadata.namespace === ns && p.metadata.name === 'k8s-flows-isolate')) {
          await send(b, 'DELETE', `${NP_API}/namespaces/${ns}/networkpolicies/k8s-flows-isolate`);
        }
        this.flash(T.act.done(`${ns}/${name}`));
      } else if (act === 'unlimit') {
        const [ns, kind, name] = arg!.split('|');
        if (await this.ask({ title: T.act.delTitle(`${BW.join(', ')} (${kind}/${name})`), text: '', ok: T.act.unlimit }) === null) return;
        await send(b, 'PATCH', `/apis/apps/v1/namespaces/${ns}/${kind}/${name}`,
          JSON.stringify({ spec: { template: { metadata: { annotations: { [BW[0]]: null, [BW[1]]: null } } } } }), 'application/merge-patch+json');
        this.flash(T.act.done(`${kind}/${name}`));
      } else return;
      if (['block', 'isolate', 'limit', 'unpolicy', 'unisolate', 'unlimit'].includes(act)) { this.objsAt = 0; void this.poll(); }
    } catch (e) {
      this.flash((e as Error).message, false);
    }
  }

  private podCidrs(v6: boolean): string[] {
    const s = new Set<string>();
    for (const n of this.objs?.nodes ?? []) for (const c of n.spec?.podCIDRs ?? (n.spec?.podCIDR ? [n.spec.podCIDR] : [])) if (c.includes(':') === v6) s.add(c);
    return [...s];
  }

  private async block() {
    const f = this.all.find((x) => x.key === this.selKey);
    if (!f) return;
    const A = this.T.act;
    const { client: c, server: s } = f;
    const labels = { [MANAGED]: MANAGER };
    const notes: string[] = [];
    if (this.cni?.netpol === 'no') notes.push(fmt(A.notEnforced, { c: this.cni.name }));
    const title = A.blockTitle(endLabel(c), `${f.svc ? `${endLabel(f.svc)} → ` : ''}${endLabel(s)}`);

    // Cilium: a real deny rule, scoped to the port
    if (this.cni?.ciliumPolicy && c.kind === 'pod' && s.kind === 'pod') {
      const id = identity(c), sel = stable(s.labels);
      if (!id || !Object.keys(sel).length) { this.flash(A.noLabels, false); return; }
      const obj = {
        apiVersion: 'cilium.io/v2', kind: 'CiliumNetworkPolicy',
        metadata: { name: dnsName('k8s-flows-deny', c.name.replace(/-[a-z0-9]{8,10}-[a-z0-9]{5}$/, ''), 'to', s.name.replace(/-[a-z0-9]{8,10}-[a-z0-9]{5}$/, ''), String(f.serverPort)), namespace: s.ns, labels },
        spec: {
          endpointSelector: { matchLabels: sel },
          enableDefaultDeny: { ingress: false, egress: false },
          ingressDeny: [{ fromEndpoints: [{ matchLabels: { [id[0]]: id[1], 'k8s:io.kubernetes.pod.namespace': c.ns } }], toPorts: [{ ports: [{ port: String(f.serverPort), protocol: f.proto.toUpperCase() }] }] }],
        },
      };
      if (await this.create(`/apis/cilium.io/v2/namespaces/${s.ns}/ciliumnetworkpolicies`, obj, title, [fmt(A.blockCilium, { p: `${f.serverPort}/${f.proto}` }), ...notes].join('\n'))) this.flash(A.done(obj.metadata.name));
      return;
    }

    let ns: string, obj: Obj, text: string;
    if (s.kind === 'pod') {
      const sel = stable(s.labels);
      if (!Object.keys(sel).length) { this.flash(A.noLabels, false); return; }
      const existing = this.engine!.selecting(s, 'Ingress');
      if (f.policy?.ingress === 'allow') notes.push(fmt(A.already, { p: f.policy.allowing.join(', ') }));
      else if (!existing.length) notes.push(A.isolated);
      const v6 = (c.ip || s.ip).includes(':');
      const any = v6 ? '::/0' : '0.0.0.0/0';
      let rules: Obj[];
      if (c.kind === 'pod') {
        const id = identity(c);
        if (!id) { this.flash(A.noLabels, false); return; }
        const cidrs = this.podCidrs(v6);
        rules = [
          { from: [{ namespaceSelector: { matchExpressions: [{ key: 'kubernetes.io/metadata.name', operator: 'NotIn', values: [c.ns] }] } }] },
          { from: [{ namespaceSelector: { matchLabels: { 'kubernetes.io/metadata.name': c.ns } }, podSelector: { matchExpressions: [{ key: id[0], operator: 'NotIn', values: [id[1]] }] } }] },
        ];
        if (cidrs.length) rules.push({ from: [{ ipBlock: { cidr: any, except: cidrs } }] }); else notes.push(A.noPodCidr);
        text = fmt(A.blockIngress, { l: `${id[0]}=${id[1]}` });
      } else {
        rules = [{ from: [{ namespaceSelector: {} }] }, { from: [{ ipBlock: { cidr: any, except: [`${c.ip}/${v6 ? 128 : 32}`] } }] }];
        text = fmt(A.blockExt, { ip: c.ip });
      }
      ns = s.ns!;
      obj = {
        apiVersion: 'networking.k8s.io/v1', kind: 'NetworkPolicy',
        metadata: { name: dnsName('k8s-flows-block', c.kind === 'pod' ? identity(c)![1] : c.ip, 'to', Object.values(sel)[0] ?? s.name), namespace: ns, labels },
        spec: { podSelector: { matchLabels: sel }, policyTypes: ['Ingress'], ingress: rules },
      };
    } else if (c.kind === 'pod') {
      const sel = stable(c.labels);
      if (!Object.keys(sel).length || !s.ip) { this.flash(A.noLabels, false); return; }
      if (f.policy?.egress === 'allow') notes.push(fmt(A.already, { p: f.policy.allowing.join(', ') }));
      const v6 = s.ip.includes(':');
      ns = c.ns!;
      obj = {
        apiVersion: 'networking.k8s.io/v1', kind: 'NetworkPolicy',
        metadata: { name: dnsName('k8s-flows-block', Object.values(sel)[0] ?? c.name, 'to', s.ip), namespace: ns, labels },
        spec: {
          podSelector: { matchLabels: sel }, policyTypes: ['Egress'],
          egress: [{ to: [{ namespaceSelector: {} }] }, { to: [{ ipBlock: { cidr: v6 ? '::/0' : '0.0.0.0/0', except: [`${s.ip}/${v6 ? 128 : 32}`] } }] }],
        },
      };
      text = fmt(A.blockEgress, { ip: s.ip });
    } else { this.flash(A.cantBlock, false); return; }
    if (await this.create(`${NP_API}/namespaces/${ns}/networkpolicies`, obj, title, [text, ...notes].join('\n'))) this.flash(A.done(obj.metadata.name));
  }

  private async isolate(side: 'client' | 'server') {
    const f = this.all.find((x) => x.key === this.selKey);
    const e = side === 'client' ? f?.client : f?.server;
    if (!e || e.kind !== 'pod') return;
    const A = this.T.act, b = this.o.bridge()!;
    const np = {
      apiVersion: 'networking.k8s.io/v1', kind: 'NetworkPolicy',
      metadata: { name: 'k8s-flows-isolate', namespace: e.ns, labels: { [MANAGED]: MANAGER } },
      spec: { podSelector: { matchLabels: { [ISO]: 'true' } }, policyTypes: ['Ingress', 'Egress'] },
    };
    const exists = this.objs!.nps.some((p) => p.metadata.namespace === e.ns && p.metadata.name === 'k8s-flows-isolate');
    const notes = this.cni?.netpol === 'no' ? `\n${fmt(A.notEnforced, { c: this.cni.name })}` : '';
    const label = `metadata.labels["${ISO}"]: "true"  →  pod ${e.ns}/${e.name}\n\n`;
    if (await this.ask({ title: A.isoTitle(endLabel(e)), text: A.isoText + notes, yaml: label + toYaml(np), ok: A.isolateC.split(' ')[0] }) === null) return;
    if (!exists) await send(b, 'POST', `${NP_API}/namespaces/${e.ns}/networkpolicies`, JSON.stringify(np), 'application/json');
    await send(b, 'PATCH', `/api/v1/namespaces/${e.ns}/pods/${e.name}`, JSON.stringify({ metadata: { labels: { [ISO]: 'true' } } }), 'application/merge-patch+json');
    this.flash(A.done(endLabel(e)));
  }

  private async limit(side: 'client' | 'server') {
    const f = this.all.find((x) => x.key === this.selKey);
    const e = side === 'client' ? f?.client : f?.server;
    if (!e || e.kind !== 'pod') return;
    const A = this.T.act, b = this.o.bridge()!;
    const w = ownerOf(e.obj);
    if (!w) { this.flash(A.noOwner, false); return; }
    const cur = e.obj.metadata.annotations?.[BW[0]] ?? '10M';
    const warn = this.cni?.bandwidth === 'egress' ? `\n${A.bwEgress}`
      : this.cni && (this.cni.bandwidth === 'no' || this.cni.bandwidth === 'unknown') ? `\n${fmt(A.bwWarn, { c: this.cni.name })}` : '';
    const rate = await this.ask({ title: A.limitTitle(`${w[0]}/${w[1]} (${e.ns})`), text: A.limitText + warn, input: cur, ok: A.apply });
    if (rate === null) return;
    if (!/^\d+(\.\d+)?[KMGT]?$/.test(rate)) { this.flash(A.badRate, false); return; }
    await send(b, 'PATCH', `/apis/apps/v1/namespaces/${e.ns}/${w[0]}/${w[1]}`,
      JSON.stringify({ spec: { template: { metadata: { annotations: { [BW[0]]: rate, [BW[1]]: rate } } } } }), 'application/merge-patch+json');
    this.flash(A.done(`${w[0]}/${w[1]} ≤ ${rate}`));
  }
}
