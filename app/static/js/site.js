// Lien vers le site d'un nom de domaine vu sur le réseau. Le nom vient du trafic : seul un nom d'hôte bien formé devient un lien.
const PART = /^[a-z0-9]([a-z0-9_-]{0,61}[a-z0-9])?$/i;

/** Adresse à ouvrir pour ce nom, ou "" s'il ne désigne pas un site (adresse IP, nom sans point, résolution inverse…). */
export function site(name, scheme = "https") {
  const n = String(name ?? "").trim().replace(/^\*\./, "").replace(/\.$/, "").toLowerCase(), parts = n.split("."), end = parts.at(-1);
  if (n.length > 253 || parts.length < 2 || !parts.every(p => PART.test(p)) || /^\d+$/.test(end) || end === "arpa") return "";
  return `${scheme === "http" ? "http" : "https"}://${n}/`;
}
