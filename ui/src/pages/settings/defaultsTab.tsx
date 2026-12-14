import { Alert, Button, Checkbox, Input, InputNumber, Message, Modal, Radio, Select, Table } from "@arco-design/web-react";
import { useEffect, useMemo, useState, type ReactNode } from "react";
import type { DefaultsField, DefaultsPreview, DefaultsRevision, DefaultsSettings, DefaultsView } from "../../api/types.ts";
import { Async, Badge, Empty, LoadError, Panel } from "../../components/ui.tsx";
import { asApiError, isGlobalAdmin, useApp, useLoad } from "../../lib/app.tsx";
import { useLang } from "../../lib/i18n.tsx";
import {
  LEVELS,
  MAX_REASON,
  MODES,
  affectedText,
  byField,
  changeNote,
  changeValue,
  fieldName,
  formOf,
  formProblems,
  formatBytes,
  kindOf,
  levelName,
  modeName,
  problemNote,
  proxiesText,
  proxyLines,
  proxyWide,
  reasonProblem,
  revisionSummary,
  sameSettings,
  settingsOf,
  warningText,
  type DefaultsForm,
  type Unit,
} from "./defaults.ts";
import { When } from "./parts.tsx";
import { actorName } from "./rules.ts";

// The installation's defaults (controlplane/defaults): what every route and Gateway inherits
// when it sets nothing of its own. Readers of the platform see them; administrator accounts of
// all namespaces change them, always through a preview, and a change that relaxes takes a
// confirmation and a reason. Restoring an older value goes through the same preview.

type T = (zh: string, en: string) => string;

// What was previewed, and for which settings: a form changed since is previewed again.
interface Previewed {
  key: string;
  settings: DefaultsSettings;
  result: DefaultsPreview;
}

function Field({ title, help, children }: { title: string; help?: ReactNode; children: ReactNode }) {
  return (
    <div className="set-f">
      <span>{title}</span>
      {children}
      {help && <span className="faint set-help">{help}</span>}
    </div>
  );
}

export function Defaults() {
  const { t } = useLang();
  const { backend, info, account, demo } = useApp();
  const state = useLoad(() => backend.getDefaults(), [backend]);
  const [view, setView] = useState<DefaultsView | null>(null);
  const [form, setForm] = useState<DefaultsForm | null>(null);
  const [previewed, setPreviewed] = useState<Previewed | null>(null);
  const [previewing, setPreviewing] = useState(false);
  const [busy, setBusy] = useState(false);
  const [serverProblems, setServerProblems] = useState<string[]>([]);
  const [confirm, setConfirm] = useState(false);
  const [reason, setReason] = useState("");
  const [restoredFrom, setRestoredFrom] = useState<string | null>(null);

  const reset = (v: DefaultsView) => {
    setView(v);
    setForm(formOf(v.settings, v.builtIn));
    setPreviewed(null);
    setServerProblems([]);
    setConfirm(false);
    setReason("");
    setRestoredFrom(null);
  };
  useEffect(() => {
    if (state.data) reset(state.data);
  }, [state.data]);

  // Writes are for administrator accounts of all namespaces; a token's caller edits the
  // ConfigMap with kubectl. The server checks again.
  const canWrite = Boolean(info.defaults && info.writable && isGlobalAdmin(account, demo) && view && view.problem !== "missing");
  const next = useMemo(() => (form ? settingsOf(form) : {}), [form]);
  const nextKey = JSON.stringify(next);
  const problems = useMemo(() => (form && view ? formProblems(form, view.limits, t) : []), [form, view, t]);
  // Unreadable settings are shown as all built-in; saving over them is a change even when
  // the form matches.
  const dirty = view !== null && (!sameSettings(next, view.settings) || view.problem === "unreadable");
  const preview = previewed && previewed.key === nextKey ? previewed.result : null;

  if (state.error?.status === 503) {
    return (
      <Panel title={t("全局默认", "Defaults")}>
        <Empty kind="quiet">
          <b>{t("这个控制面没有全局默认值", "This control plane keeps no installation defaults")}</b>
          <div>{t("每条路由与网关使用内置默认值：观察模式、平衡级别、检查上限 1 MiB、不信任任何代理。", "Every route and Gateway uses the built-in values: Observe, Balanced, a 1 MiB inspection limit, no proxy trusted.")}</div>
          {state.error.message && <div className="faint mono">{state.error.message}</div>}
        </Empty>
      </Panel>
    );
  }
  if (state.error) return <Panel title={t("全局默认", "Defaults")}><LoadError error={state.error} /></Panel>;

  const set = (patch: Partial<DefaultsForm>) => {
    setServerProblems([]);
    setForm((f) => (f ? { ...f, ...patch } : f));
  };

  const runPreview = async () => {
    setPreviewing(true);
    setServerProblems([]);
    try {
      const result = await backend.previewDefaults(next);
      setPreviewed({ key: nextKey, settings: next, result });
      setConfirm(false);
    } catch (e) {
      const err = asApiError(e);
      if (err.status === 422) setServerProblems(err.problems.length ? err.problems : [err.message]);
      else if (err.status === 429) Message.warning(t("预览请求太多，请稍后再试。", "Too many previews at once; try again shortly."));
      else Message.error(err.message);
    } finally {
      setPreviewing(false);
    }
  };

  const save = async () => {
    if (!view || !preview || !previewed) return;
    setBusy(true);
    try {
      const v = await backend.putDefaults({
        settings: previewed.settings,
        resourceVersion: view.resourceVersion,
        ...(preview.relaxes ? { confirmRelax: true, reason: reason.trim() } : {}),
      });
      reset(v);
      Message.success(t("已保存；控制面重新构建各网关的配置后生效", "Saved; it takes effect as the control plane rebuilds each Gateway's configuration"));
    } catch (e) {
      const err = asApiError(e);
      if (err.status === 422) setServerProblems(err.problems.length ? err.problems : [err.message]);
      else if (err.status === 409 && /relaxes/.test(err.message)) {
        // The stored values changed under the preview, so that it now relaxes: preview again.
        setPreviewed(null);
        Message.warning(t("这次修改会放宽防护：请重新预览、确认并填写原因。", "The change relaxes protection: preview it again, confirm and give a reason."));
      } else if (err.status === 409) {
        Modal.warning({
          title: t("没有保存", "Not saved"),
          content: t(`全局默认值在你读取之后被改过（${err.message}）。请重新读取，再改一次。`, `The defaults changed since you read them (${err.message}). Read them again and change them once more.`),
          okText: t("重新读取", "Read again"),
          onOk: () => state.reload(),
        });
      } else if (err.status === 403) Message.error(t("只有管理全部命名空间的管理员账号能修改全局默认值。", "Only an administrator account of all namespaces may change the defaults."));
      else Message.error(err.message);
    } finally {
      setBusy(false);
    }
  };

  const restore = (r: DefaultsRevision) => {
    if (!view) return;
    setForm(formOf(r.before, view.builtIn));
    setPreviewed(null);
    setServerProblems([]);
    setConfirm(false);
    setReason("");
    setRestoredFrom(r.time);
    window.scrollTo({ top: 0, behavior: "smooth" });
    Message.info(t("已把这次修改之前的值填进表单，预览后才会保存。", "The values from before that change are in the form; nothing is saved until you preview and save."));
  };

  const reasonIssue = preview?.relaxes ? reasonProblem(reason, t) : null;
  const canSave = canWrite && preview !== null && preview.changes.length + (view?.problem === "unreadable" ? 1 : 0) > 0 && (!preview.relaxes || (confirm && reasonIssue === null));

  return (
    <Async state={state}>
      {() => view && form && (
        <>
          <Panel title={t("全局默认", "Defaults")} sub={t("每条路由、每个网关自己没有设置时继承这里的值", "What every route and Gateway inherits when it sets nothing of its own")}>
            <div className="set-form">
              {problemNote(view, t) && <Alert type="warning" content={problemNote(view, t)} />}
              {view.warnings.length > 0 && <Alert type="warning" content={<ul className="set-problems">{view.warnings.map((w) => <li key={w}>{warningText(w, t)}</li>)}</ul>} />}
              {!canWrite && view.problem !== "missing" && (
                <p className="faint set-note">{account
                  ? t("只有管理全部命名空间的管理员账号能修改；这里只读。", "Only an administrator account of all namespaces may change these; read-only here.")
                  : t(`用令牌登录时只读；要改请用 kubectl 编辑 ConfigMap ${view.configMap}。`, `Read-only with a token; to change them, edit the ConfigMap ${view.configMap} with kubectl.`)}</p>
              )}
              {restoredFrom && <Alert type="info" content={<>{t("表单里是这次修改之前的值：", "The form holds the values from before the change at ")}<When iso={restoredFrom} />{t("。预览后保存才生效。", ". Preview and save to apply them.")}</>} />}

              <Field title={t("默认防护模式", "Default mode")} help={t("没有自己的 WAF 策略设置模式的路由用这里的值。不提供「关闭」：要关 WAF 的路由在自己的策略里关。建议先观察、确认没有误报再拦截。", "Routes whose own WAF policies set no mode take this one. Off is not offered: a route that needs WAF off says so in its own policy. Observe first, and block once false positives are dealt with.")}>
                <Radio.Group disabled={!canWrite} value={form.mode} onChange={(v: DefaultsForm["mode"]) => set({ mode: v })}>
                  <Radio value="">{t(`跟随内置默认（${modeName(view.builtIn.mode, t)}）`, `Built-in (${modeName(view.builtIn.mode, t)})`)}</Radio>
                  {MODES.map((m) => <Radio key={m} value={m}>{modeName(m, t)}</Radio>)}
                </Radio.Group>
              </Field>

              <Field title={t("CRS 级别", "CRS level")} help={t("核心规则集的检测强度。越严格命中越多，误报也越多。", "How hard the Core Rule Set looks. Stricter matches more, false positives too.")}>
                <Radio.Group disabled={!canWrite} value={form.level} onChange={(v: DefaultsForm["level"]) => set({ level: v })}>
                  <Radio value="">{t(`跟随内置默认（${levelName(view.builtIn.level, t)}）`, `Built-in (${levelName(view.builtIn.level, t)})`)}</Radio>
                  {LEVELS.map((l) => <Radio key={l} value={l}>{levelName(l, t)}</Radio>)}
                </Radio.Group>
              </Field>

              <Field title={t("检查上限", "Inspection limit")} help={t(`每个请求体最多检查多少，范围 ${formatBytes(view.limits.minInspectBodyBytes)}–${formatBytes(view.limits.maxInspectBodyBytes)}；超出的部分不检查、放行并计数。路由的请求体上限更小时以路由的为准。调大会让每个请求占用更多检查预算。`, `How much of each request body is inspected, from ${formatBytes(view.limits.minInspectBodyBytes)} to ${formatBytes(view.limits.maxInspectBodyBytes)}; the rest passes uninspected and is counted. A route's smaller body limit wins. Larger takes more of the inspection budget per request.`)}>
                <Radio.Group disabled={!canWrite} value={form.inspectSet ? "set" : ""} onChange={(v: string) => set({ inspectSet: v === "set" })}>
                  <Radio value="">{t(`跟随内置默认（${formatBytes(view.builtIn.inspectBodyBytes ?? 0)}）`, `Built-in (${formatBytes(view.builtIn.inspectBodyBytes ?? 0)})`)}</Radio>
                  <Radio value="set">{t("指定", "Set")}</Radio>
                </Radio.Group>
                {form.inspectSet && (
                  <span className="df-size">
                    <InputNumber disabled={!canWrite} min={1} precision={0} value={form.amount} onChange={(v) => set({ amount: typeof v === "number" ? v : undefined })} />
                    <Select disabled={!canWrite} value={form.unit} onChange={(u: Unit) => set({ unit: u })} options={[...(form.unit === "B" ? [{ label: "B", value: "B" }] : []), { label: "KiB", value: "KiB" }, { label: "MiB", value: "MiB" }]} />
                  </span>
                )}
              </Field>

              <ProxiesField form={form} view={view} canWrite={canWrite} set={set} t={t} />

              {(problems.length > 0 || serverProblems.length > 0) && <Alert type="error" content={<ul className="set-problems">{[...problems, ...serverProblems].map((p) => <li key={p}>{p}</li>)}</ul>} />}

              {canWrite && (
                <div className="df-actions">
                  <Button type="primary" size="small" loading={previewing} disabled={!dirty || problems.length > 0} onClick={runPreview}>{t("预览改动", "Preview changes")}</Button>
                  {(dirty || restoredFrom) && <Button size="small" type="text" onClick={() => reset(view)}>{t("撤销修改", "Discard changes")}</Button>}
                  {!dirty && <span className="faint set-help">{t("和现在存的一样。", "Same as stored.")}</span>}
                  {previewed && !preview && <span className="faint set-help">{t("表单改过了，请重新预览。", "The form changed since the preview; preview again.")}</span>}
                </div>
              )}
              <span className="faint set-help">{t(`保存在 ConfigMap ${view.configMap}；每次修改都记进审计日志。`, `Kept in the ConfigMap ${view.configMap}; every change is in the audit log.`)}</span>
            </div>
          </Panel>

          {preview && canWrite && (
            <PreviewPanel preview={preview} unreadable={view.problem === "unreadable"} confirm={confirm} setConfirm={setConfirm} reason={reason} setReason={setReason}
              reasonIssue={reasonIssue} canSave={canSave} busy={busy} onSave={save} />
          )}

          <HistoryPanel view={view} canWrite={canWrite} onRestore={restore} />
        </>
      )}
    </Async>
  );
}

function ProxiesField({ form, view, canWrite, set, t }: { form: DefaultsForm; view: DefaultsView; canWrite: boolean; set: (p: Partial<DefaultsForm>) => void; t: T }) {
  const lines = proxyLines(form.proxies);
  const wide = lines.filter(proxyWide);
  return (
    <Field title={t("可信代理", "Trusted proxies")} help={
      <>
        {t("客户端地址取自这些代理转发来的 X-Forwarded-For。没有 mxwaf.matrixplus.io/trusted-proxies 注解的网关用这里的列表；网关的注解会整个替换它，注解为空表示不信任任何代理。",
          "The client address is read from the X-Forwarded-For these proxies send. Gateways without the mxwaf.matrixplus.io/trusted-proxies annotation use this list; a Gateway's annotation replaces it whole, and an empty annotation trusts no proxy.")}
        <br />
        {t("没有「跳数」设置（有意为之）：请把每一层代理的出口地址段都列出来。范围太宽时，其中任何主机（包括集群里的 Pod）都能伪造客户端地址，从而绕过频率规则、封禁、等候室、慢请求隔舱和 IP 组。",
          "There is no hop count, by design: list the egress ranges of every proxy layer. A range too wide lets any host in it, cluster pods included, forge the client address, which gets past rate rules, bans, the waiting room, the bulkhead and IP groups.")}
      </>
    }>
      <Radio.Group disabled={!canWrite} value={form.proxiesSet ? "set" : ""} onChange={(v: string) => set({ proxiesSet: v === "set" })}>
        <Radio value="">{t(`跟随内置默认（${proxiesText(view.builtIn.trustedProxies, t)}）`, `Built-in (${proxiesText(view.builtIn.trustedProxies, t)})`)}</Radio>
        <Radio value="set">{t("指定列表", "Set a list")}</Radio>
      </Radio.Group>
      {form.proxiesSet && (
        <>
          <Input.TextArea disabled={!canWrite} className="mono" value={form.proxies} rows={Math.min(10, Math.max(3, lines.length + 1))}
            placeholder={t("每行一个地址或网段，例如 192.0.2.0/24", "One address or range a line, e.g. 192.0.2.0/24")} onChange={(v) => set({ proxies: v })} />
          <span className="faint set-help">
            {t(`${lines.length}/${view.limits.maxTrustedProxies} 条`, `${lines.length}/${view.limits.maxTrustedProxies}`)}
            {lines.length === 0 && t("；列表为空等于跟随内置默认。", "; an empty list is the same as the built-in value.")}
          </span>
          {wide.length > 0 && <Alert type="warning" content={t(`这些网段太宽，其中任何主机都能自报客户端地址：${wide.join("、")}。请只列代理自己的出口地址段。`, `These ranges are wide; any host in them can name its own client address: ${wide.join(", ")}. List the proxies' own egress ranges only.`)} />}
        </>
      )}
    </Field>
  );
}

function PreviewPanel({ preview, unreadable, confirm, setConfirm, reason, setReason, reasonIssue, canSave, busy, onSave }: {
  preview: DefaultsPreview; unreadable: boolean; confirm: boolean; setConfirm: (v: boolean) => void; reason: string; setReason: (v: string) => void;
  reasonIssue: string | null; canSave: boolean; busy: boolean; onSave: () => void;
}) {
  const { t } = useLang();
  const groups = byField(preview.changes);
  return (
    <Panel title={t("改动预览", "Preview")} sub={t("按现在存的值比较；什么都还没有保存", "Against what is stored now; nothing is saved yet")} className="df-preview">
      <div className="set-form">
        {groups.length === 0 && !unreadable && <Empty kind="quiet">{t("和现在生效的值一样，没有改动。", "Nothing changes against what is in effect.")}</Empty>}
        {groups.map(([field, changes]) => <ChangeGroup key={field} field={field} changes={changes} preview={preview} />)}
        {preview.reconnects && <Alert type="warning" content={t("可信代理改变的网关会重建监听器：现有连接会被排空，长连接（如 WebSocket）断开重连。", "Gateways whose trusted proxies change rebuild their listeners: existing connections are drained, and long-lived ones such as WebSockets reconnect.")} />}
        {preview.partial && <Alert type="info" content={t("有的网关配置还没有构建好，没算进去：上面的数目可能偏少。", "Some Gateways' configuration is not built yet and was not counted: the counts above may be short.")} />}
        {preview.warnings.length > 0 && <Alert type="warning" content={<ul className="set-problems">{preview.warnings.map((w) => <li key={w}>{warningText(w, t)}</li>)}</ul>} />}
        {preview.relaxes && (
          <div className="df-relax">
            <Checkbox checked={confirm} onChange={(v: boolean) => setConfirm(v)}>
              <b>{t("我确认这次修改会放宽防护", "I confirm this change relaxes protection")}</b>
            </Checkbox>
            <div className="set-f">
              <span>{t("原因（记进审计日志）", "Reason (kept in the audit log)")}</span>
              <Input value={reason} maxLength={MAX_REASON} showWordLimit placeholder={t("为什么要放宽，例如：换了 CDN 出口地址段", "Why it relaxes, e.g. the CDN's egress ranges changed")} onChange={setReason} />
              {reason !== "" && reasonIssue && <span className="set-err">{reasonIssue}</span>}
            </div>
          </div>
        )}
        <div className="df-actions">
          <Button type="primary" size="small" status={preview.relaxes ? "danger" : undefined} loading={busy} disabled={!canSave} onClick={onSave}>{preview.relaxes ? t("确认放宽并保存", "Relax and save") : t("保存", "Save")}</Button>
        </div>
      </div>
    </Panel>
  );
}

function ChangeGroup({ field, changes, preview }: { field: DefaultsField; changes: DefaultsPreview["changes"]; preview: DefaultsPreview }) {
  const { t } = useLang();
  const first = changes[0];
  const affected = preview.affected[field];
  return (
    <div className="df-change">
      <div className="df-change-h">
        <b>{fieldName(field, t)}</b>
        {first && <span className="mono">{changeValue(field, first.from, t)} → {changeValue(field, first.to, t)}</span>}
        {changes.map((c) => { const k = kindOf(c.kind, t); return <Badge key={c.kind} tone={k.tone} icon={null}>{k.text}</Badge>; })}
      </div>
      {changes.map((c) => { const n = changeNote(c, t); return n ? <span key={c.kind} className="dim set-help">{n}</span> : null; })}
      {affected && (
        <div className="df-affected">
          <span className={affected.count > 0 ? "" : "faint"}>{affectedText(field, affected.count, t)}</span>
          {affected.sample.length > 0 && (
            <span className="set-chips">
              {affected.sample.map((n) => <span key={n} className="set-chip mono">{n}</span>)}
              {affected.count > affected.sample.length && <span className="set-chip more">{t(`等 ${affected.count} 个`, `${affected.count} in all`)}</span>}
            </span>
          )}
        </div>
      )}
      {field === "mode" && preview.flagged && (
        <span className="df-flagged">
          {t(`过去 24 小时这些路由有 ${preview.flagged.requests.toLocaleString()} 次请求被记录，切换后会被拦截`, `In the last 24 hours these routes recorded ${preview.flagged.requests.toLocaleString()} requests that Block would stop`)}
          {!preview.flagged.complete && t("（这是下限：只数了请求最多的路由，或事件存储没有完整回答）", " (a lower bound: only the busiest routes were counted, or the event store did not answer in full)")}
        </span>
      )}
    </div>
  );
}

function HistoryPanel({ view, canWrite, onRestore }: { view: DefaultsView; canWrite: boolean; onRestore: (r: DefaultsRevision) => void }) {
  const { t } = useLang();
  return (
    <Panel title={<>{t("修改记录", "History")} <span className="faint set-count">{t(`（最近 ${view.history.length} 次，最多保留 20 次）`, `(last ${view.history.length}, at most 20 kept)`)}</span></>}
      sub={t("恢复只把那次修改之前的值填进表单，仍要预览、确认后保存", "Restoring only fills the form with the values from before that change; it still goes through preview and save")} flush>
      {view.history.length === 0 ? <Empty>{t("还没有修改记录。", "No changes yet.")}</Empty> : (
        <Table<DefaultsRevision> rowKey={(r) => `${r.time}/${r.by}`} data={view.history} pagination={false} border={false} columns={[
          { title: t("时间", "Time"), width: 130, render: (_, r) => <When iso={r.time} /> },
          { title: t("操作人", "By"), width: 160, render: (_, r) => <span className="mono">{actorName(r.by).name}</span> },
          { title: t("改动", "Change"), render: (_, r) => {
            const lines = revisionSummary(r, view.builtIn, t);
            return <span className="df-sum">{lines.length ? lines.map((l) => <span key={l}>{l}</span>) : <span className="faint">{t("没有改动", "No change")}</span>}</span>;
          } },
          { title: "", width: 90, render: (_, r) => r.relaxes ? <Badge tone="bad" icon={null}>{t("放宽", "Relaxed")}</Badge> : null },
          { title: "", width: 170, align: "right", render: (_, r) => !canWrite ? null : r.beforeUnknown ? <span className="faint">{t("之前的值读不出，不能恢复", "What was before did not read")}</span> : <Button size="mini" type="text" onClick={() => onRestore(r)}>{t("恢复为这次之前的值", "Restore what was before")}</Button> },
        ]} />
      )}
    </Panel>
  );
}
