// Perte et latence simulées : écrit les commandes Linux « tc netem », ne lance rien.
/** Carte réseau d'une machine Proxmox, côté hôte. */
export const card = g => !g ? "" : g.kind === "lxc" ? `veth${g.id}i0` : `tap${g.id}i0`;

/** { error, start, stop } : le retrait est programmé avant la dégradation, qui finit donc seule. */
export function netem(o) {
  const n = v => v === "" || v == null ? 0 : Number(v), no = error => ({ error, start: "", stop: "" });
  const dev = String(o.dev ?? ""), delay = n(o.delay), jitter = n(o.jitter), loss = n(o.loss), rate = n(o.rate), secs = n(o.secs);
  if (!/^[a-zA-Z0-9][\w.-]{0,14}$/.test(dev)) return no("dev");
  if (!(delay >= 0 && delay <= 5000)) return no("delay");
  if (!(jitter >= 0 && jitter <= delay)) return no("jitter");
  if (!(loss >= 0 && loss <= 100)) return no("loss");
  if (!(rate >= 0 && rate <= 10000)) return no("rate");
  if (!(Number.isInteger(secs) && secs >= 5 && secs <= 3600)) return no("secs");
  if (!delay && !loss && !rate) return no("empty");
  const what = [delay && `delay ${delay}ms` + (jitter ? ` ${jitter}ms` : ""), loss && `loss ${loss}%`, rate && `rate ${rate}mbit`].filter(Boolean).join(" "), stop = `tc qdisc del dev ${dev} root netem`;
  return { error: "", start: `nohup sh -c 'sleep ${secs}; ${stop}' >/dev/null 2>&1 & tc qdisc add dev ${dev} root netem ${what}`, stop };
}
