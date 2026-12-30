// Where an agent runs and what is around it, as the agent reports it. Nothing in here is trusted.

export type Address = { on: string; mac: string; ips: string[] };
export type Neighbor = { ip: string; mac: string; on: string; name: string };
export type Peer = { ip: string; port: number; way: "to" | "from" };
export type Place = {
  /** Such as "Amazon EC2" or "Docker container". */
  kind: string; product: string; region: string; zone: string; instance: string; network: string; node: string;
  addresses: Address[]; gateway: string; dns: string[];
  /** Only if the machine allows the network check. */
  open: boolean; neighbors: Neighbor[]; peers: Peer[];
};
/** An agent, as the others may know it. */
export type Known = { id: string; name: string; ip: string | null; place: Place | null };

const IP = /^[0-9a-fA-F:.]{2,45}$/, MAC = /^[0-9a-f]{2}(:[0-9a-f]{2}){5}$/;

export function cleanPlace(value: unknown): Place | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  const v = value as Record<string, unknown>;
  const text = (x: unknown, max = 80) => (typeof x === "string" ? x.replace(/[\0-\x1f\x7f]/g, " ").trim().slice(0, max) : "");
  const ip = (x: unknown) => (typeof x === "string" && IP.test(x) ? x : ""), mac = (x: unknown) => (typeof x === "string" && MAC.test(x) ? x : "");
  const list = (x: unknown, max: number) => (Array.isArray(x) ? x.slice(0, max) : []) as Record<string, unknown>[];
  return {
    kind: text(v.kind), product: text(v.product), region: text(v.region), zone: text(v.zone), instance: text(v.instance), network: text(v.network), node: text(v.node),
    addresses: list(v.addresses, 20).map((a) => ({ on: text(a?.on, 20), mac: mac(a?.mac), ips: (list(a?.ips, 10) as unknown[]).filter((i): i is string => typeof i === "string" && /^[0-9a-fA-F:.]{2,45}\/\d{1,3}$/.test(i)) })),
    gateway: ip(v.gateway), dns: (list(v.dns, 5) as unknown[]).map(ip).filter(Boolean), open: v.open === true,
    neighbors: list(v.neighbors, 100).map((n) => ({ ip: ip(n?.ip), mac: mac(n?.mac), on: text(n?.on, 20), name: text(n?.name) })).filter((n) => n.ip),
    peers: list(v.peers, 60).filter((p) => ip(p?.ip) && Number.isInteger(p.port) && (p.port as number) > 0 && (p.port as number) < 65_536)
      .map((p) => ({ ip: p.ip as string, port: p.port as number, way: p.way === "from" ? "from" as const : "to" as const })),
  };
}

const own = (p: Place | null) => new Set(p?.addresses.flatMap((a) => a.ips.map((i) => i.split("/")[0]!)));

/**
 * Puts the names of other agents on what one agent sees. The same private address exists in many networks, so an
 * address alone proves nothing: it takes the same network card, or the same address in a network that both are in.
 */
export function around(me: Known, others: Known[]) {
  const place = me.place, mine = own(place);
  const shared = (o: Known) => (!!me.ip && o.ip === me.ip) || (!!place?.network && o.place?.network === place.network);
  const byCard = new Map(others.flatMap((o) => (o.place?.addresses ?? []).filter((a) => a.mac).map((a) => [a.mac, o] as const)));
  const byAddress = new Map(others.filter(shared).flatMap((o) => [...own(o.place)].filter((ip) => !mine.has(ip)).map((ip) => [ip, o] as const)));
  const name = (o: Known | undefined) => (o ? { agent: o.name, agent_id: o.id } : { agent: null, agent_id: null });
  return {
    // Behind the same router, or in the same office or cloud network.
    together: others.filter(shared).map((o) => ({ id: o.id, name: o.name })),
    neighbors: (place?.neighbors ?? []).map((n) => ({ ...n, ...name(byCard.get(n.mac) ?? byAddress.get(n.ip)) })),
    peers: (place?.peers ?? []).map((p) => ({ ...p, ...name(byAddress.get(p.ip)) })),
  };
}

/** The same as a few lines of text, for a chat and for the AI. */
export function placeLines(me: Known, others: Known[], max = 15): string[] {
  const p = me.place, near = around(me, others), few = (list: string[]) => list.slice(0, max).join("; ") + (list.length > max ? `; and ${list.length - max} more` : "");
  const at = p && [[p.kind, p.product].filter(Boolean).join(" "), p.zone || p.region, p.instance, p.node && `on node ${p.node}`].filter(Boolean).join(", ");
  const ips = p?.addresses.flatMap((a) => a.ips.map((i) => `${i} (${a.on})`)) ?? [];
  return [
    at && `Runs on: ${at}`, me.ip && `Public address: ${me.ip}`, ips.length && `Own addresses: ${few(ips)}`, p?.network && `Network: ${p.network}`,
    p?.gateway && `Gateway: ${p.gateway}`, p?.dns.length && `DNS: ${p.dns.join(", ")}`,
    near.together.length && `Agents in the same network: ${few(near.together.map((a) => a.name))}`,
    near.neighbors.length && `Neighbors it has seen: ${few(near.neighbors.map((n) => [n.ip, n.agent ? `agent ${n.agent}` : n.name].filter(Boolean).join(" ")))}`,
    near.peers.length && `Private connections: ${few(near.peers.map((c) => `${c.way === "to" ? "to" : "from"} ${c.ip}${c.agent ? ` (agent ${c.agent})` : ""}${c.way === "to" ? ` port ${c.port}` : ` to its port ${c.port}`}`))}`,
  ].filter((x): x is string => !!x);
}
