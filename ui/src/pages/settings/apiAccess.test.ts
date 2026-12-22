import assert from "node:assert/strict";
import { test } from "node:test";
import { apiBase, backupCommands, bearerTryCommand, controlPlaneOf, tokenDaysLeft, tokenExpired, tokenHoursValid, tokenNameProblem, tokenPresets, DEFAULT_HOURS, DURATION_PRESETS, MAX_HOURS, revokeCommand, saNameProblem, tokenCommands, tryCommand, validHours, type TokenForm } from "./apiAccess.ts";

test("the control plane's name comes from the appearance ConfigMap, or not at all", () => {
  assert.deepEqual(controlPlaneOf("mxwaf-system/dev-controlplane-appearance"), { namespace: "mxwaf-system", prefix: "dev-controlplane" });
  assert.deepEqual(controlPlaneOf("ns/a.b-appearance"), { namespace: "ns", prefix: "a.b" });
  for (const bad of [undefined, null, 7, "", "dev-controlplane-appearance", "/x-appearance", "ns/", "ns/-appearance", "ns/x-appearances", "ns/x-look",
    "a/b/c-appearance", "Ns/x-appearance", "ns/X-appearance", "ns/x;rm -rf ~-appearance", "ns/$(id)-appearance", "ns/x y-appearance", "ns/-x-appearance", `ns/${"a".repeat(243)}-appearance`]) {
    assert.equal(controlPlaneOf(bad), null, String(bad));
  }
  assert.ok(controlPlaneOf(`ns/${"a".repeat(242)}-appearance`));
});

test("durations run from an hour to a year", () => {
  assert.equal(DEFAULT_HOURS, 720);
  assert.deepEqual(DURATION_PRESETS.map((p) => p.hours), [1, 24, 168, 720, 2160, 8760]);
  for (const h of [1, 720, MAX_HOURS]) assert.ok(validHours(h), String(h));
  for (const h of [0, -1, 1.5, MAX_HOURS + 1, Number.NaN, "720", undefined]) assert.equal(validHours(h), false, String(h));
});

test("a ServiceAccount name is a DNS-1123 label", () => {
  assert.equal(saNameProblem("waf-ci"), null);
  assert.equal(saNameProblem("a"), null);
  assert.equal(saNameProblem("a".repeat(63)), null);
  assert.equal(saNameProblem(""), "empty");
  assert.equal(saNameProblem("a".repeat(64)), "long");
  for (const bad of ["Waf", "-a", "a-", "a.b", "a_b", "a b", "a;b", "$(id)"]) assert.equal(saNameProblem(bad), "format", bad);
});

const form = (f: Partial<TokenForm> = {}): TokenForm => ({ namespace: "shop", home: "shop", access: "reader", hours: 720, sa: "waf-ci", ...f });
const cp = { namespace: "mxwaf-system", prefix: "dev-controlplane" };

test("one namespace: a RoleBinding there", () => {
  assert.deepEqual(tokenCommands(form(), cp), [
    "kubectl -n shop create serviceaccount waf-ci",
    "kubectl -n shop create rolebinding waf-ci --clusterrole=dev-controlplane-api-reader --serviceaccount=shop:waf-ci",
    "kubectl -n shop create token waf-ci --duration=720h",
  ]);
  assert.equal(revokeCommand(form()), "kubectl -n shop delete rolebinding waf-ci");
});

test("every namespace: a ClusterRoleBinding, the ServiceAccount where it was put", () => {
  assert.deepEqual(tokenCommands(form({ namespace: null, home: "ci", access: "editor", hours: 1, sa: "deploy" }), cp), [
    "kubectl -n ci create serviceaccount deploy",
    "kubectl create clusterrolebinding deploy-ci --clusterrole=dev-controlplane-api-editor --serviceaccount=ci:deploy",
    "kubectl -n ci create token deploy --duration=1h",
  ]);
  assert.equal(revokeCommand(form({ namespace: null, home: "ci", sa: "deploy" })), "kubectl delete clusterrolebinding deploy-ci");
});

test("an unknown control plane keeps the placeholder", () => {
  assert.equal(tokenCommands(form(), null)?.[1], "kubectl -n shop create rolebinding waf-ci --clusterrole=<release>-controlplane-api-reader --serviceaccount=shop:waf-ci");
});

test("nothing is rendered from a form Kubernetes would refuse", () => {
  for (const f of [form({ sa: "" }), form({ sa: "Bad" }), form({ sa: "a;id" }), form({ hours: 0 }), form({ hours: 9000 }), form({ namespace: "../x" }), form({ namespace: null, home: "" }), form({ namespace: null, home: "$(id)" })]) {
    assert.equal(tokenCommands(f, cp), null, JSON.stringify(f));
  }
  assert.equal(revokeCommand(form({ sa: "x y" })), null);
});

test("the try-it line names the API and no token", () => {
  assert.equal(apiBase("https://waf.example.test:8443"), "https://waf.example.test:8443/api/v1");
  assert.equal(tryCommand("https://waf.example.test"), 'curl -H "Authorization: Bearer $TOKEN" https://waf.example.test/api/v1/info');
  for (const bad of ["null", "file://", "https://x.test/$(id)", "https://x.test path", "javascript:alert(1)"]) assert.equal(apiBase(bad), "<console-address>/api/v1", bad);
});

test("backup commands fill what is known and leave the release", () => {
  const b = backupCommands(cp);
  assert.equal(b.database, "kubectl exec -n mxwaf-system <release>-eventstore-pg-0 -c postgres -- pg_dump -h /var/run/postgresql -U postgres -Fc mxwaf > mxwaf-$(date +%Y%m%d).dump");
  assert.equal(b.settings, "kubectl get -n mxwaf-system configmap dev-controlplane-defaults dev-controlplane-appearance dev-controlplane-alerting -o yaml > mxwaf-settings.yaml");
  assert.equal(b.secrets, "kubectl get -n mxwaf-system secret dev-controlplane-alerting <release>-eventstore-db -o yaml > mxwaf-secrets.yaml");
  assert.equal(b.objects, "kubectl get wafpolicies,accesspolicies,ipgroups,authpolicies,gateways,httproutes -A -o yaml > mxwaf-objects.yaml");
  const u = backupCommands(null);
  assert.equal(u.settings, "kubectl get -n <ns> configmap <release>-controlplane-defaults <release>-controlplane-appearance <release>-controlplane-alerting -o yaml > mxwaf-settings.yaml");
  assert.ok(u.database.startsWith("kubectl exec -n <ns> "));
});

test("host token names follow the server's rule", () => {
  assert.equal(tokenNameProblem("", []), "empty");
  assert.equal(tokenNameProblem("deploy-bot", []), null);
  assert.equal(tokenNameProblem("ci.v2_x", []), null);
  assert.equal(tokenNameProblem("Deploy", []), "form");
  assert.equal(tokenNameProblem("-x", []), "form");
  assert.equal(tokenNameProblem("x-", []), "form");
  assert.equal(tokenNameProblem("a".repeat(64), []), "form");
  assert.equal(tokenNameProblem("a".repeat(63), []), null);
  assert.equal(tokenNameProblem("grafana", ["grafana"]), "taken");
});

test("host token lifetimes", () => {
  const now = Date.parse("2026-12-20T00:00:00Z");
  assert.equal(tokenExpired("2026-12-19T23:59:59Z", now), true);
  assert.equal(tokenExpired("2026-12-20T00:00:01Z", now), false);
  assert.equal(tokenExpired("garbage", now), true);
  assert.deepEqual(tokenPresets(1, 8784).map((p) => p.key), ["1h", "24h", "7d", "30d", "90d", "1y"]);
  assert.deepEqual(tokenPresets(24, 720).map((p) => p.key), ["24h", "7d", "30d"]);
  assert.equal(tokenHoursValid(8784, 1, 8784), true);
  assert.equal(tokenHoursValid(8785, 1, 8784), false);
  assert.equal(tokenHoursValid(1.5, 1, 8784), false);
  assert.equal(tokenHoursValid(undefined, 1, 8784), false);
  assert.doesNotMatch(bearerTryCommand("http://127.0.0.1:5192"), /mxwt_/);
});

test("days left on a token round down", () => {
  const now = Date.parse("2026-12-20T00:00:00Z");
  assert.equal(tokenDaysLeft("2026-12-27T12:00:00Z", now), 7);
  assert.equal(tokenDaysLeft("2026-12-20T05:00:00Z", now), 0);
  assert.equal(tokenDaysLeft("2026-12-19T00:00:00Z", now), 0);
});
