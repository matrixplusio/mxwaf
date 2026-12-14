import { Button, Input, Message, Select, Tooltip } from "@arco-design/web-react";
import { useMemo, useState } from "react";
import type { ApiError } from "../../api/backend.ts";
import type { AccessPolicy, AccessPolicySpec, AnyPolicy, DecisionEvent, IpGroupRef, Page } from "../../api/types.ts";
import { I } from "../../components/icons.tsx";
import { Async, ConditionBadge, Empty, ErrorBox, Panel } from "../../components/ui.tsx";
import { asApiError, readOnlyText, useApp, useLoad, type Loaded } from "../../lib/app.tsx";
import { useLang } from "../../lib/i18n.tsx";
import { accessWeakenings, withField, type Weakening } from "../../lib/policy.ts";
import { href } from "../../lib/route.ts";
import { CopyButton } from "../attack/overview.tsx";
import { MAX_ENTRIES, cidrProblem, entrySize, problemText } from "./cidr.ts";
import { AclHits } from "./Hits.tsx";
import { hitsPerEntry, type PolicyHits } from "./hitData.ts";
import { WeakenModal, targetText } from "./shared.tsx";
import { MAX_GROUP_REFS, refKey, refTo } from "./groups.ts";
import { currentVersion } from "../../lib/write.ts";

function Chip({ kind, entry, hits, readOnly, hit, onRemove }: { kind: "allow" | "deny"; entry: string; hits: number | undefined; readOnly: boolean; hit: boolean; onRemove: () => void }) {
  const { t } = useLang();
  const size = entrySize(entry);
  return (
    <span className={`acl-chip ${kind}${hit ? " acl-hit" : ""}`}>
      <I name={kind === "deny" ? "ban" : "check"} />
      <span className="mono">{entry}</span>
      {size !== null && size !== "1" && (
        <Tooltip content={t(`覆盖 ${size} 个地址`, `Covers ${size} addresses`)}><small className="acl-size">{size}</small></Tooltip>
      )}
      {hits !== undefined && hits > 0 && (
        <Tooltip content={t(`近 24 小时拒绝了这个范围内的 ${hits} 个请求`, `Refused ${hits} requests from this range in the last 24 hours`)}><small className="acl-hitn num">{hits.toLocaleString()}</small></Tooltip>
      )}
      <CopyButton text={entry} label={t("复制", "Copy")} />
      {!readOnly && (
        <Tooltip content={t("移除（保存前可撤销）", "Remove (undo before saving)")}>
          <button type="button" className="acl-x" aria-label={t(`移除 ${entry}`, `Remove ${entry}`)} onClick={onRemove}><I name="x" /></button>
        </Tooltip>
      )}
    </span>
  );
}

function EntryList({ kind, entries, original, highlight, readOnly, hitEvents, onChange }: { kind: "allow" | "deny"; entries: string[]; original: string[]; highlight: string; readOnly: boolean; hitEvents: DecisionEvent[] | undefined; onChange: (next: string[]) => void }) {
  const { t } = useLang();
  const [text, setText] = useState("");
  const [error, setError] = useState<string | null>(null);
  const add = () => {
    // Pasting several at once is common, so whitespace and commas separate entries.
    const items = text.split(/[\s,]+/).filter((s) => s !== "");
    if (items.length === 0) return;
    const bad = items.map((s) => [s, cidrProblem(s)] as const).filter(([, p]) => p !== null);
    if (bad.length > 0) {
      setError(bad.map(([s, p]) => `${s}: ${problemText(p!, t)}`).join("；"));
      return;
    }
    const next = [...new Set([...entries, ...items])];
    if (next.length > MAX_ENTRIES) {
      setError(t(`一条名单最多 ${MAX_ENTRIES} 项`, `At most ${MAX_ENTRIES} entries per list`));
      return;
    }
    onChange(next);
    setText("");
    setError(null);
  };
  const q = highlight.trim();
  // Removed but not yet saved: shown struck through with an undo, so a slip costs nothing.
  const removed = original.filter((e) => !entries.includes(e));
  const added = new Set(entries.filter((e) => !original.includes(e)));
  // Allow-list hits are not refusals, so only deny entries get a count.
  const hitsOf = (e: string) => (kind === "deny" && hitEvents ? hitsPerEntry(e, hitEvents) : undefined);
  return (
    <div className="acl-entries">
      <div className="acl-tags">
        {entries.length === 0 && removed.length === 0 && <span className="faint">{kind === "allow" ? t("未设置（继承上一层）", "Not set (inherited)") : t("没有条目", "No entries")}</span>}
        {entries.map((e) => (
          <span key={e} className={added.has(e) ? "acl-new-chip" : undefined}>
            <Chip kind={kind} entry={e} hits={hitsOf(e)} readOnly={readOnly} hit={Boolean(q && e.includes(q))} onRemove={() => onChange(entries.filter((x) => x !== e))} />
          </span>
        ))}
        {removed.map((e) => (
          <span key={`rm-${e}`} className="acl-chip removed">
            <span className="mono">{e}</span>
            <button type="button" className="acl-undo" onClick={() => onChange([...entries, e])}><I name="undo" />{t("撤销移除", "Undo")}</button>
          </span>
        ))}
      </div>
      {!readOnly && (
        <>
          <Input
            size="small"
            value={text}
            status={error ? "error" : undefined}
            placeholder={t("地址或网段，如 192.0.2.0/24，回车添加", "Address or prefix, e.g. 192.0.2.0/24; Enter to add")}
            onChange={(v) => { setText(v); setError(null); }}
            onPressEnter={add}
            addAfter={<span className="acl-add" role="button" tabIndex={0} onClick={add} onKeyDown={(e) => e.key === "Enter" && add()}>{t("添加", "Add")}</span>}
          />
          {error && <span className="acl-err" role="alert">{error}</span>}
        </>
      )}
    </div>
  );
}

// A group the policy may name: its own namespace's, or a global one.
export interface GroupOption {
  namespace: string;
  name: string;
  entries: number;
  description?: string;
}

function GroupPicker({ kind, refs, original, options, policyNamespace, readOnly, onChange }: { kind: "allow" | "deny"; refs: IpGroupRef[]; original: IpGroupRef[]; options: GroupOption[] | null; policyNamespace: string; readOnly: boolean; onChange: (next: IpGroupRef[]) => void }) {
  const { t } = useLang();
  const keys = new Set(refs.map((r) => refKey(r, policyNamespace)));
  const known = new Map((options ?? []).map((o) => [`${o.namespace}/${o.name}`, o]));
  const removed = original.filter((r) => !keys.has(refKey(r, policyNamespace)));
  const label = (r: IpGroupRef) => (r.namespace && r.namespace !== policyNamespace ? `${r.namespace}/${r.name}` : r.name);
  const free = (options ?? []).filter((o) => !keys.has(`${o.namespace}/${o.name}`));
  return (
    <div className="acl-groups">
      {refs.map((r) => {
        const o = known.get(refKey(r, policyNamespace));
        return (
          <span key={refKey(r, policyNamespace)} className={`acl-chip ${kind}${options && !o ? " acl-missing" : ""}`}>
            <I name="layers" />
            <span className="mono">@{label(r)}</span>
            {o ? <small className="acl-size">{o.entries}</small> : options && <Tooltip content={t("找不到这个组：策略无效，路由回 503", "No such group: the policy is invalid and its routes answer 503")}><small className="acl-size">!</small></Tooltip>}
            {!readOnly && (
              <button type="button" className="acl-x" aria-label={t(`移除 ${label(r)}`, `Remove ${label(r)}`)} onClick={() => onChange(refs.filter((x) => refKey(x, policyNamespace) !== refKey(r, policyNamespace)))}><I name="x" /></button>
            )}
          </span>
        );
      })}
      {removed.map((r) => (
        <span key={`rm-${refKey(r, policyNamespace)}`} className="acl-chip removed">
          <span className="mono">@{label(r)}</span>
          <button type="button" className="acl-undo" onClick={() => onChange([...refs, r])}><I name="undo" />{t("撤销移除", "Undo")}</button>
        </span>
      ))}
      {!readOnly && options && free.length > 0 && refs.length < MAX_GROUP_REFS && (
        <Select size="mini" style={{ width: 180 }} placeholder={kind === "allow" ? t("加入放行组", "Add an allow group") : t("加入拒绝组", "Add a deny group")} value={undefined}
          onChange={(v: string) => {
            const o = free.find((x) => `${x.namespace}/${x.name}` === v);
            if (o) onChange([...refs, refTo(o.namespace, o.name, policyNamespace)]);
          }}>
          {free.map((o) => (
            <Select.Option key={`${o.namespace}/${o.name}`} value={`${o.namespace}/${o.name}`}>
              {o.namespace === policyNamespace ? o.name : `${o.name}（${t("全局", "global")}）`}
            </Select.Option>
          ))}
        </Select>
      )}
    </div>
  );
}

function PolicyCard({ initial, query, hitEvents, groups, onConflict, onSaved }: { initial: AccessPolicy; query: string; hitEvents: DecisionEvent[] | undefined; groups: GroupOption[] | null | undefined; onConflict: () => void; onSaved?: () => void }) {
  const { backend, info } = useApp();
  const { t } = useLang();
  const [policy, setPolicy] = useState(initial);
  const [allow, setAllow] = useState<string[]>(initial.spec.allow ?? []);
  const [deny, setDeny] = useState<string[]>(initial.spec.deny ?? []);
  const [allowGroups, setAllowGroups] = useState<IpGroupRef[]>(initial.spec.allowGroups ?? []);
  const [denyGroups, setDenyGroups] = useState<IpGroupRef[]>(initial.spec.denyGroups ?? []);
  const [pending, setPending] = useState<Weakening[] | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);
  const readOnly = !info.writable;
  const { namespace, name } = policy.metadata;

  // Empty lists are left out: an empty allow list is refused, and absent means "inherit".
  const next: AccessPolicySpec = withField(withField(withField(withField(policy.spec, "allow", allow.length ? allow : undefined), "deny", deny.length ? deny : undefined),
    "allowGroups", allowGroups.length ? allowGroups : undefined), "denyGroups", denyGroups.length ? denyGroups : undefined);
  const dirty = JSON.stringify(next) !== JSON.stringify(policy.spec);

  const reset = () => {
    setAllow(policy.spec.allow ?? []);
    setDeny(policy.spec.deny ?? []);
    setAllowGroups(policy.spec.allowGroups ?? []);
    setDenyGroups(policy.spec.denyGroups ?? []);
    setError(null);
  };
  const write = async () => {
    setBusy(true);
    setError(null);
    try {
      const saved = (await backend.replacePolicy("access", namespace, name, await currentVersion(backend, "access", namespace, name, policy.spec), next)) as AccessPolicy;
      setPolicy(saved);
      setAllow(saved.spec.allow ?? []);
      setDeny(saved.spec.deny ?? []);
      setAllowGroups(saved.spec.allowGroups ?? []);
      setDenyGroups(saved.spec.denyGroups ?? []);
      setPending(null);
      Message.success(t("已保存，生效情况看应用详情", "Saved; see the application for what took effect"));
      onSaved?.();
    } catch (e) {
      setPending(null);
      setError(asApiError(e));
    } finally {
      setBusy(false);
    }
  };
  const save = () => {
    const w = accessWeakenings(policy.spec, next);
    if (w.length > 0) setPending(w);
    else void write();
  };

  return (
    <Panel
      title={<a href={href.policy("access", namespace, name)}>{name}</a>}
      sub={targetText(policy.spec.targetRef, t)}
      actions={<ConditionBadge c={policy.status?.conditions?.[0]} />}
      foot={!readOnly && (
        <>
          <span className="faint acl-foot-note">{dirty ? t("有未保存的修改", "Unsaved changes") : t("修改后保存才会下发", "Changes are sent only when saved")}</span>
          <Button size="small" disabled={!dirty || busy} onClick={reset}>{t("撤销", "Undo")}</Button>
          <Button size="small" type="primary" disabled={!dirty} loading={busy} onClick={save}>{t("保存", "Save")}</Button>
        </>
      )}
    >
      <div className="row c2">
        <div>
          <div className="sec-t"><I name="check" />{t("放行名单", "Allow list")}<span className="faint">{t("设了就只放行这些地址", "When set, only these pass")}</span></div>
          <EntryList kind="allow" entries={allow} original={policy.spec.allow ?? []} highlight={query} readOnly={readOnly} hitEvents={hitEvents} onChange={setAllow} />
          {(groups !== undefined || allowGroups.length > 0) && <GroupPicker kind="allow" refs={allowGroups} original={policy.spec.allowGroups ?? []} options={groups ?? null} policyNamespace={namespace} readOnly={readOnly || groups === undefined} onChange={setAllowGroups} />}
        </div>
        <div>
          <div className="sec-t"><I name="ban" />{t("拒绝名单", "Deny list")}<span className="faint">{t("优先于放行名单", "Wins over the allow list")}</span></div>
          <EntryList kind="deny" entries={deny} original={policy.spec.deny ?? []} highlight={query} readOnly={readOnly} hitEvents={hitEvents} onChange={setDeny} />
          {(groups !== undefined || denyGroups.length > 0) && <GroupPicker kind="deny" refs={denyGroups} original={policy.spec.denyGroups ?? []} options={groups ?? null} policyNamespace={namespace} readOnly={readOnly || groups === undefined} onChange={setDenyGroups} />}
        </div>
      </div>
      {error && (
        <div className="acl-error">
          <ErrorBox error={error} />
          {error.status === 409 && <Button size="small" onClick={onConflict}>{t("重新读取", "Reload")}</Button>}
        </div>
      )}
      <WeakenModal items={pending} busy={busy} onOk={() => void write()} onCancel={() => setPending(null)} />
    </Panel>
  );
}

export function IpLists({ state, hits, onSaved }: { state: Loaded<Page<AnyPolicy>>; hits: Loaded<PolicyHits | null>; onSaved: () => void }) {
  const { namespace, info, backend } = useApp();
  const { t } = useLang();
  const [query, setQuery] = useState("");
  // What the cards may name: this namespace's groups and the global ones. undefined without
  // IP groups (nothing to pick); null while loading or when they cannot be read.
  const groupState = useLoad(async (): Promise<GroupOption[] | undefined> => {
    if (!info.ipGroups) return undefined;
    const [own, global] = await Promise.all([backend.listIpGroups(namespace), backend.globalIpGroups()]);
    return [
      ...own.items.map((g) => ({ namespace: g.metadata.namespace, name: g.metadata.name, entries: g.entries, description: g.description })),
      ...(global.namespace === namespace ? [] : global.items),
    ];
  }, [backend, namespace, info.ipGroups]);
  const groups = groupState.error ? null : groupState.loading ? null : groupState.data;
  const items = useMemo(() => (state.data?.items ?? []) as AccessPolicy[], [state.data]);
  const q = query.trim();
  const shown = q ? items.filter((p) => [...(p.spec.allow ?? []), ...(p.spec.deny ?? []), p.metadata.name].some((s) => s.includes(q))) : items;
  const hitEvents = hits.data?.events;
  return (
    <>
      <AclHits hits={hits} policies={items} />
      <div className="panel toolbar acl-bar">
        <Input allowClear size="small" style={{ width: 260 }} prefix={<I name="search" />} placeholder={t("查找地址或策略名", "Find an address or policy")} value={query} onChange={setQuery} />
        <span className="faint acl-hint">{t("在检测之前生效：先看拒绝名单，再看放行名单。要拒绝所有人，请在拒绝名单加 0.0.0.0/0 和 ::/0。", "Applied before detection: the deny list first, then the allow list. To refuse everyone, deny 0.0.0.0/0 and ::/0.")}</span>
        {info.writable ? (
          <Button className="acl-new" size="small" type="primary" href={href.policyNew("access", namespace)} icon={<I name="plus" />}>{t("新建访问策略", "New access policy")}</Button>
        ) : (
          <Tooltip content={readOnlyText(info, t)}><span className="faint acl-new"><I name="lock" />{t("只读", "Read-only")}</span></Tooltip>
        )}
      </div>
      <Async state={state}>
        {() => shown.length === 0 ? (
          <Panel>
            <Empty kind={q ? "filter" : "records"}>
              {q
                ? t("没有匹配的条目。换个地址片段或策略名试试。", "Nothing matches. Try part of an address or a policy name.")
                : t("这个命名空间没有访问策略。新建一条访问策略，选好生效范围，再往拒绝或放行名单里加地址。", "No access policies in this namespace. Create one, pick where it applies, then add addresses to its deny or allow list.")}
            </Empty>
          </Panel>
        ) : (
          // Cards are keyed by resourceVersion, so a reload after a conflict remounts them on the fresh version.
          <div className="acl-cards">
            {shown.map((p) => <PolicyCard key={`${p.metadata.uid}-${p.metadata.resourceVersion}`} initial={p} query={q} hitEvents={hitEvents} groups={info.ipGroups ? groups : undefined} onConflict={state.reload} onSaved={onSaved} />)}
          </div>
        )}
      </Async>
    </>
  );
}
