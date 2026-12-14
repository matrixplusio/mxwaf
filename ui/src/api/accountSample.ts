import { ApiError } from "./backend.ts";
import type { AccountApi, ManagedAccount } from "./accounts.ts";

// Sample accounts for the development server's sample mode; changes stay in the page.
export function sampleAccountApi(): AccountApi {
  const now = new Date().toISOString();
  let items: ManagedAccount[] = [
    { name: "ops-admin", role: "admin", allNamespaces: true, namespaces: [], disabled: false, mustChangePassword: false, created: now, updated: now },
    { name: "shop-viewer", role: "viewer", allNamespaces: false, namespaces: ["shop"], disabled: false, mustChangePassword: true, created: now, updated: now },
  ];
  return {
    list: async () => structuredClone(items),
    create: async (a) => {
      if (items.some((x) => x.name === a.name)) throw new ApiError(409, "the account exists");
      const made = { name: a.name, role: a.role, allNamespaces: a.allNamespaces, namespaces: a.namespaces, disabled: false, mustChangePassword: true, created: now, updated: now };
      items = [...items, made];
      return made;
    },
    update: async (name, change) => {
      const next = items.map((x) => (x.name === name ? { ...x, ...change, updated: new Date().toISOString() } : x));
      items = next;
      const found = next.find((x) => x.name === name);
      if (!found) throw new ApiError(404, "no such account");
      return found;
    },
    remove: async (name) => {
      items = items.filter((x) => x.name !== name);
    },
    resetPassword: async () => {},
  };
}
