// Helpers and validation for database sync links (edges with per-folder rules).

let sequence = 0;

export function newSyncId(prefix = "sync") {
  sequence += 1;
  return `${prefix}-${Date.now().toString(36)}-${sequence}-${Math.random().toString(36).slice(2, 8)}`;
}

export const SYNC_DIRECTIONS = [
  { value: "twoWay", label: "Two-way" },
  { value: "aToB", label: "A → B only" },
  { value: "bToA", label: "B → A only" },
];

export function directionLabel(direction) {
  return SYNC_DIRECTIONS.find((item) => item.value === direction)?.label || direction;
}

export function cleanGroupPath(path) {
  return String(path || "").trim().replace(/^\/+|\/+$/g, "");
}

/**
 * Validate sync edges and detect directed cycles that involve a one-way rule.
 * Two-way links are merge-safe in a cycle; one-way links can overwrite each
 * other and oscillate when they form a loop with any other link.
 */
export function syncGraphIssues(edges, databases = []) {
  const issues = [];
  const nameOf = (id) => {
    const database = (databases || []).find((item) => item.id === id);
    return database ? database.name : id || "?";
  };
  const list = Array.isArray(edges) ? edges : [];

  for (const edge of list) {
    const label = `${nameOf(edge.databaseA)} and ${nameOf(edge.databaseB)}`;
    if (!edge.databaseA || !edge.databaseB) {
      issues.push(`Sync link between ${label}: choose both databases.`);
      continue;
    }
    if (edge.databaseA === edge.databaseB) {
      issues.push(`Sync link between ${label}: a database cannot sync with itself.`);
    }
    if (!Array.isArray(edge.rules) || edge.rules.length === 0) {
      issues.push(`Sync link between ${label}: add at least one folder rule.`);
    }
    for (const rule of edge.rules || []) {
      for (const [field, value] of [["A", rule.groupA], ["B", rule.groupB]]) {
        const path = cleanGroupPath(value);
        if (path && (path.split("/").some((part) => part.trim() === "") || path !== String(value || "").trim())) {
          issues.push(`Sync link between ${label}: folder "${value}" on side ${field} is not a valid path.`);
        }
      }
      if (!["twoWay", "aToB", "bToA"].includes(rule.direction)) {
        issues.push(`Sync link between ${label}: choose a valid direction.`);
      }
    }
  }

  const adjacency = new Map();
  const oneWay = [];
  const addAdjacent = (from, to) => {
    if (!from || !to) return;
    if (!adjacency.has(from)) adjacency.set(from, new Set());
    adjacency.get(from).add(to);
  };
  for (const edge of list) {
    if (edge.enabled === false) continue;
    if (!edge.databaseA || !edge.databaseB || edge.databaseA === edge.databaseB) continue;
    for (const rule of edge.rules || []) {
      if (rule.direction === "twoWay") {
        addAdjacent(edge.databaseA, edge.databaseB);
        addAdjacent(edge.databaseB, edge.databaseA);
      } else if (rule.direction === "aToB") {
        addAdjacent(edge.databaseA, edge.databaseB);
        oneWay.push([edge.databaseA, edge.databaseB]);
      } else if (rule.direction === "bToA") {
        addAdjacent(edge.databaseB, edge.databaseA);
        oneWay.push([edge.databaseB, edge.databaseA]);
      }
    }
  }

  const seenCycles = new Set();
  for (const [from, to] of oneWay) {
    const parent = new Map([[to, null]]);
    const queue = [to];
    let found = false;
    while (queue.length && !found) {
      const current = queue.shift();
      for (const next of adjacency.get(current) || []) {
        if (next === from) {
          parent.set(from, current);
          found = true;
          break;
        }
        if (!parent.has(next)) {
          parent.set(next, current);
          queue.push(next);
        }
      }
    }
    if (!found) continue;
    const back = [];
    let current = from;
    const seen = new Set();
    while (current != null && !seen.has(current)) {
      seen.add(current);
      back.push(current);
      if (current === to) break;
      current = parent.get(current);
    }
    back.reverse();
    const cycle = [from, ...back];
    const key = [...new Set(cycle)].sort().join("|");
    if (seenCycles.has(key)) continue;
    seenCycles.add(key);
    issues.push(`Circular sync: ${cycle.map(nameOf).join(" → ")} — one-way rules that form a loop can overwrite each other.`);
  }
  return issues;
}
