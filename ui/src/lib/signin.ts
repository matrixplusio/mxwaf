import type { AuthPolicy, AuthPolicySpec, JWKSSource } from "../api/types.ts";

// The sign-in form: what the console writes of an AuthPolicy (oidc alone). The client
// secret is not in it: the policy names a Secret the installer makes, so no secret value
// ever passes through the console or its audit record.
export interface SignInForm {
  name: string;
  route: string;
  issuer: string;
  authorizationEndpoint: string;
  tokenEndpoint: string;
  endSessionEndpoint: string;
  caConfigMaps: string;
  clientID: string;
  clientSecret: string;
  scopes: string;
  redirectPath: string;
  signoutPath: string;
  jwksKind: "uri" | "configMap" | "service";
  jwksURI: string;
  jwksConfigMap: string;
  jwksService: string;
  jwksPort: string;
  jwksPath: string;
  claimHeaders: string;
}

export const DEFAULT_REDIRECT = "/.mxwaf/oidc/callback";
export const DEFAULT_SIGNOUT = "/.mxwaf/oidc/signout";
export const CLIENT_SECRET_TYPE = "mxwaf.matrixplus.io/oidc-client";

export const emptyForm = (): SignInForm => ({
  name: "", route: "", issuer: "", authorizationEndpoint: "", tokenEndpoint: "", endSessionEndpoint: "", caConfigMaps: "",
  clientID: "", clientSecret: "", scopes: "openid", redirectPath: "", signoutPath: "", jwksKind: "uri", jwksURI: "",
  jwksConfigMap: "", jwksService: "", jwksPort: "", jwksPath: "", claimHeaders: "",
});

const words = (s: string) => s.split(/[\s,]+/).filter((w) => w !== "");
const refs = (s: string) => words(s).map((name) => ({ name }));

// "claim=header" pairs, one per entry.
function claims(s: string): { claim: string; header: string }[] {
  return words(s).map((w) => {
    const [claim = "", header = ""] = w.split("=");
    return { claim, header };
  });
}

export function formSpec(f: SignInForm): AuthPolicySpec {
  let jwks: JWKSSource;
  if (f.jwksKind === "configMap") jwks = { configMapRef: { name: f.jwksConfigMap } };
  else if (f.jwksKind === "service") jwks = { backendRef: { name: f.jwksService, port: Number(f.jwksPort) }, path: f.jwksPath };
  else jwks = { uri: f.jwksURI, caCertificateRefs: refs(f.caConfigMaps) };
  // Optional fields are left out rather than sent empty: the API refuses an empty string
  // where the CRD wants a pattern.
  const oidc: NonNullable<AuthPolicySpec["oidc"]> = {
    issuer: f.issuer,
    authorizationEndpoint: f.authorizationEndpoint,
    tokenEndpoint: f.tokenEndpoint,
    caCertificateRefs: refs(f.caConfigMaps),
    clientID: f.clientID,
    clientSecretRef: { name: f.clientSecret },
    scopes: words(f.scopes),
    jwks,
  };
  if (f.endSessionEndpoint) oidc.endSessionEndpoint = f.endSessionEndpoint;
  if (f.redirectPath) oidc.redirectPath = f.redirectPath;
  if (f.signoutPath) oidc.signoutPath = f.signoutPath;
  if (f.claimHeaders.trim()) oidc.claimToHeaders = claims(f.claimHeaders);
  return { targetRef: { group: "gateway.networking.k8s.io", kind: "HTTPRoute", name: f.route }, oidc };
}

export function policyForm(p: AuthPolicy): SignInForm {
  const o = p.spec.oidc;
  const f = { ...emptyForm(), name: p.metadata.name, route: p.spec.targetRef.name };
  if (!o) return f;
  const j = o.jwks;
  return {
    ...f,
    issuer: o.issuer, authorizationEndpoint: o.authorizationEndpoint, tokenEndpoint: o.tokenEndpoint, endSessionEndpoint: o.endSessionEndpoint ?? "",
    caConfigMaps: o.caCertificateRefs.map((r) => r.name).join(", "), clientID: o.clientID, clientSecret: o.clientSecretRef.name,
    scopes: o.scopes.join(" "), redirectPath: o.redirectPath ?? "", signoutPath: o.signoutPath ?? "",
    jwksKind: j.configMapRef ? "configMap" : j.backendRef ? "service" : "uri",
    jwksURI: j.uri ?? "", jwksConfigMap: j.configMapRef?.name ?? "", jwksService: j.backendRef?.name ?? "",
    jwksPort: j.backendRef ? String(j.backendRef.port) : "", jwksPath: j.path ?? "",
    claimHeaders: (o.claimToHeaders ?? []).map((c) => `${c.claim}=${c.header}`).join(", "),
  };
}

// Why the console only shows a policy: a replace writes the whole spec, and what it cannot
// write would be lost.
export function readOnlyWhy(p: AuthPolicy): "jwt" | "noOIDC" | null {
  if (p.spec.jwt !== undefined || p.spec.extAuth !== undefined) return "jwt";
  if (!p.spec.oidc) return "noOIDC";
  return null;
}

const DNS = /^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$/;
const LABEL = /^[a-z0-9]([-a-z0-9]*[a-z0-9])?$/;
const PATH = /^\/[A-Za-z0-9._~/-]*$/;
// What a URL may hold unescaped, as the control plane checks: Envoy refuses the route
// table over one it cannot parse.
const URL_CHARS = /^(?:[A-Za-z0-9\-._~:/@!$&'()*+,;=]|%[0-9A-Fa-f]{2})*$/;

export type Field = keyof SignInForm;

// What the form can tell before sending; the control plane checks again, and the policy's
// status says what only the cluster knows (the Secret, CA, keys, allow-list).
export function formProblems(f: SignInForm): Field[] {
  const bad: Field[] = [];
  const https = (s: string) => /^https:\/\/[a-z0-9.-]+(:\d{1,5})?\/./.test(s) && URL_CHARS.test(s) && !/[?#]/.test(s);
  if (!DNS.test(f.name) || f.name.length > 253) bad.push("name");
  if (!DNS.test(f.route) || f.route.length > 253) bad.push("route");
  if (!f.issuer || f.issuer.length > 512) bad.push("issuer");
  if (!https(f.authorizationEndpoint)) bad.push("authorizationEndpoint");
  if (!https(f.tokenEndpoint)) bad.push("tokenEndpoint");
  if (f.endSessionEndpoint && !https(f.endSessionEndpoint)) bad.push("endSessionEndpoint");
  const cas = words(f.caConfigMaps);
  if (cas.length === 0 || cas.length > 8 || !cas.every((c) => DNS.test(c))) bad.push("caConfigMaps");
  if (!/^[!-~]{1,256}$/.test(f.clientID)) bad.push("clientID");
  if (!DNS.test(f.clientSecret)) bad.push("clientSecret");
  const scopes = words(f.scopes);
  if (!scopes.includes("openid") || scopes.length > 16 || !scopes.every((s) => /^[A-Za-z0-9._:/-]{1,64}$/.test(s))) bad.push("scopes");
  if (f.redirectPath && !PATH.test(f.redirectPath)) bad.push("redirectPath");
  if (f.signoutPath && !PATH.test(f.signoutPath)) bad.push("signoutPath");
  if ((f.redirectPath || DEFAULT_REDIRECT) === (f.signoutPath || DEFAULT_SIGNOUT)) bad.push("signoutPath");
  if (f.jwksKind === "uri" && !https(f.jwksURI)) bad.push("jwksURI");
  if (f.jwksKind === "configMap" && !DNS.test(f.jwksConfigMap)) bad.push("jwksConfigMap");
  if (f.jwksKind === "service") {
    if (!LABEL.test(f.jwksService)) bad.push("jwksService");
    const port = Number(f.jwksPort);
    if (!Number.isInteger(port) || port < 1 || port > 65535) bad.push("jwksPort");
    if (!/^\/[A-Za-z0-9._~/%:@+=,-]*$/.test(f.jwksPath)) bad.push("jwksPath");
  }
  const pairs = claims(f.claimHeaders);
  if (pairs.length > 8 || !pairs.every((c) => /^[A-Za-z0-9_-]{1,64}$/.test(c.claim) && /^[a-z0-9]([-a-z0-9]{0,30}[a-z0-9])?$/.test(c.header))) bad.push("claimHeaders");
  return [...new Set(bad)];
}

// The commands that make what the policy names. Placeholders only: the secret is typed
// into the shell, never into the console. A name comes from a stored policy, which anyone
// who may write AuthPolicies wrote: one that is not a Kubernetes name is shown as a
// placeholder, and every value is single-quoted, so that copying the commands into a
// shell can run nothing but kubectl.
export function setupCommands(namespace: string, f: Pick<SignInForm, "clientSecret" | "caConfigMaps">): string {
  const name = (s: string | undefined, placeholder: string) => (s !== undefined && DNS.test(s) && s.length <= 253 ? s : placeholder);
  const ns = shellQuote(name(namespace, "<namespace>"));
  const secret = shellQuote(name(f.clientSecret, "<secret-name>"));
  const ca = shellQuote(name(words(f.caConfigMaps)[0], "<ca-configmap>"));
  return [
    `kubectl -n ${ns} create secret generic ${secret} \\`,
    `  --type=${CLIENT_SECRET_TYPE} \\`,
    `  --from-literal=client-secret='<client secret from the provider>'`,
    `kubectl -n ${ns} create configmap ${ca} --from-file=ca.crt='<provider-ca.pem>'`,
  ].join("\n");
}

// POSIX single quotes: nothing inside is special but the quote itself.
export function shellQuote(s: string): string {
  return `'${s.replaceAll("'", `'\\''`)}'`;
}
