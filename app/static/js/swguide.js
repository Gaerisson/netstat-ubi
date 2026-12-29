/** Ajout guidé d'un switch : ce qu'il faut vérifier et ce qui manque. Aucun accès à la page, donc essayable seul. */

/** Marques dont le menu est connu ; `none` : gamme sans SNMP, à choisir soi-même car la marque seule ne la révèle pas. */
export const FAMILIES = [
  { id: "netgear", brands: ["Netgear"] }, { id: "netgear-plus", none: true }, { id: "tplink", brands: ["TP-Link"] },
  { id: "cisco", brands: ["Cisco"] }, { id: "mikrotik", brands: ["MikroTik"] }, { id: "zyxel", brands: ["Zyxel"] }, { id: "tplink-easy", none: true },
];
export const family = brand => FAMILIES.find(f => brand && f.brands?.includes(brand))?.id || "";

/** Points à vérifier après un essai raté, du plus probable au moins probable. */
export const why = (code, version) => version === "web"
  ? { silent: ["page", "address", "busy"], timeout: ["page", "address", "busy"], unreachable: ["page", "address", "busy"], auth: ["webpass", "webuser"], parse: ["model"], "http:404": ["model"] }[code] || []
  : code === "silent" || code === "timeout" || code === "unreachable" ? version === "3" ? ["on", "address", "limit"] : ["on", "community", "address", "limit"]
    : code === "auth" ? ["user", "proto", "level"] : code === "parse" ? ["version"] : [];

/** Ce que l'essai a trouvé ; n vaut 0 pour ce que le switch ne donne pas. */
export const gives = (i, version) => (version === "web" ? ["ports"] : ["ports", "fdb", "neigh", "poe"]).map(k => ({ k, n: Number(i[k]) || 0 }));
