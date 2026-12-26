import { readFileSync } from "node:fs";
import { isDeepStrictEqual } from "node:util";

function read(name) {
  return JSON.parse(readFileSync(new URL(name, import.meta.url), "utf8"));
}

// Identical local IDs deliberately refer to independent installations.
export function baselines() {
  const { installations, ...shared } = read("lode.before.json");
  const lode = installations.map(installation => structuredClone({ ...shared, installation }));
  return [...lode, read("potask.before.json")];
}

// Compare the immutable projection taken immediately before and after linking.
// Credential inventories are expected to change. Check those separately in A10/A11.
const immutable = {
  lode: ["depot", "branch", "principal", "grp", "grp_member", "acl", "revision",
    "mod_shelves_shelf", "mod_shelves_change", "mod_locks_lock"],
  potask: ["projects", "teams", "users", "members", "tasks", "audit", "comments",
    "assignments", "proposals"],
};

function canonical(value) {
  if (Array.isArray(value)) return value.map(canonical);
  if (!value || typeof value !== "object") return value;
  return Object.fromEntries(Object.keys(value).sort().map(key => [key, canonical(value[key])]));
}

function projection(rows) {
  if (!Array.isArray(rows)) throw new Error("Missing table projection");
  return rows.map(row => JSON.stringify(canonical(row))).sort();
}

export function assertPreserved(before, after) {
  if (before.format !== 1 || after.format !== before.format ||
      !Object.hasOwn(immutable, before.product) || before.product !== after.product ||
      !before.installation?.id || !isDeepStrictEqual(before.installation, after.installation)) {
    throw new Error("Different installation or snapshot format");
  }
  for (const table of immutable[before.product]) {
    const expected = projection(before.rows[table]);
    const actual = projection(after.rows[table]);
    if (!isDeepStrictEqual(expected, actual)) {
      // Never include record contents in CI diagnostics.
      throw new Error("Changed migration baseline: " + table);
    }
  }
}
