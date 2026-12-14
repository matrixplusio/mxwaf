import { Button, Input, Message, Modal, Popconfirm, Table, Tooltip } from "@arco-design/web-react";
import type { ColumnProps } from "@arco-design/web-react/es/Table/interface";
import { useState } from "react";
import type { ApiError } from "../../api/backend.ts";
import type { GlobalIpGroup, IpGroup, IpGroupSpec, IpGroupSummary, IpGroupUsage } from "../../api/types.ts";
import { I } from "../../components/icons.tsx";
import { Async, Badge, Empty, ErrorBox, Panel } from "../../components/ui.tsx";
import { asApiError, isGlobalAdmin, readOnlyText, useApp, useLoad } from "../../lib/app.tsx";
import { useLang } from "../../lib/i18n.tsx";
import { NAME_RE, type Weakening } from "../../lib/policy.ts";
import { CopyButton, When } from "../attack/overview.tsx";
import { MAX_GROUPS, groupProblems, groupWeakenings, parseEntries } from "./groups.ts";
import { WeakenModal } from "./shared.tsx";

type T = (zh: string, en: string) => string;

function usedText(g: IpGroupUsage, t: T): string {
  const named = g.usedBy.map((u) => `${u.namespace}/${u.name}（${u.list === "allow" ? t("放行", "allow") : t("拒绝", "deny")}）`);
  const hidden = g.usedByCount - g.usedBy.length;
  if (hidden > 0) named.push(t(`另有 ${hidden} 处在你无权查看访问策略的命名空间`, `${hidden} more in namespaces whose access policies you may not list`));
  return named.join("\n");
}

// Uses the caller may not see could be either list, so the hint assumes both.
function usesForHint(g: IpGroupUsage): IpGroup["usedBy"] {
  if (g.usedByCount <= g.usedBy.length) return g.usedBy;
  return [...g.usedBy, { namespace: "", name: "", list: "allow" }, { namespace: "", name: "", list: "deny" }];
}

// Create (group null) or edit a group. The server checks again; a 409 means someone else
// changed it since it was read.
// Edit: the list holds summaries, so the group is read in full first.
function GroupEdit({ namespace, name, onClose, onSaved }: { namespace: string; name: string; onClose: () => void; onSaved: () => void }) {
  const { backend } = useApp();
  const { t } = useLang();
  const state = useLoad(() => backend.getIpGroup(namespace, name), [backend, namespace, name]);
  if (state.error) {
    return (
      <Modal visible title={t(`编辑 IP 组 ${name}`, `Edit IP group ${name}`)} footer={null} onCancel={onClose} unmountOnExit>
        <ErrorBox error={state.error} />
      </Modal>
    );
  }
  return state.data ? <GroupModal namespace={namespace} group={state.data} onClose={onClose} onSaved={onSaved} /> : null;
}

function GroupModal({ namespace, group, onClose, onSaved }: { namespace: string; group: IpGroup | null; onClose: () => void; onSaved: () => void }) {
  const { backend } = useApp();
  const { t } = useLang();
  const [name, setName] = useState(group?.metadata.name ?? "");
  const [description, setDescription] = useState(group?.spec.description ?? "");
  const [text, setText] = useState((group?.spec.entries ?? []).join("\n"));
  const [problems, setProblems] = useState<string[]>([]);
  const [pending, setPending] = useState<Weakening[] | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);
  const spec = (): IpGroupSpec => {
    const entries = parseEntries(text);
    return { ...(description.trim() ? { description: description.trim() } : {}), ...(entries.length ? { entries } : {}) };
  };
  const write = async () => {
    setBusy(true);
    setError(null);
    try {
      if (group) await backend.replaceIpGroup(namespace, group.metadata.name, group.metadata.resourceVersion ?? "", spec());
      else await backend.createIpGroup(namespace, name, spec());
      Message.success(group ? t("已保存，引用它的策略随之更新", "Saved; the policies naming it follow") : t("已创建", "Created"));
      onSaved();
      onClose();
    } catch (e) {
      setPending(null);
      setError(asApiError(e));
    } finally {
      setBusy(false);
    }
  };
  const save = () => {
    const s = spec();
    const found = groupProblems(s, t);
    if (!group && (!NAME_RE.test(name) || name.length > 253)) found.unshift(t("名称只能用小写字母、数字、- 和 .", "Names take lowercase letters, digits, - and ."));
    setProblems(found);
    if (found.length > 0) return;
    const w = group ? groupWeakenings(group.spec.entries ?? [], s.entries ?? [], usesForHint(group)) : [];
    if (w.length > 0) setPending(w);
    else void write();
  };
  return (
    <Modal
      visible
      title={group ? t(`编辑 IP 组 ${group.metadata.name}`, `Edit IP group ${group.metadata.name}`) : t("新建 IP 组", "New IP group")}
      okText={t("保存", "Save")}
      cancelText={t("取消", "Cancel")}
      confirmLoading={busy}
      onOk={save}
      onCancel={onClose}
      unmountOnExit
    >
      <div className="acl-gform">
        <label>
          <span>{t("名称", "Name")}</span>
          <Input value={name} disabled={group !== null} maxLength={253} placeholder="office" onChange={setName} />
        </label>
        <label>
          <span>{t("说明", "Description")}</span>
          <Input value={description} maxLength={256} placeholder={t("例如：办公出口", "e.g. office exits")} onChange={setDescription} />
        </label>
        <label>
          <span>{t("地址或网段（每行一个，最多 1024 个）", "Addresses or prefixes (one a line, at most 1024)")}</span>
          <Input.TextArea className="mono" value={text} autoSize={{ minRows: 6, maxRows: 14 }} placeholder={"192.0.2.0/24\n2001:db8::/32"} onChange={setText} />
        </label>
        {group && group.usedByCount > 0 && (
          <p className="faint">{t(`被 ${group.usedByCount} 处访问策略引用，保存后它们一起更新。`, `Named ${group.usedByCount} times by access policies; they all follow the save.`)}</p>
        )}
        {problems.length > 0 && <ul className="acl-err" role="alert">{problems.slice(0, 8).map((p) => <li key={p}>{p}</li>)}</ul>}
        {error && <ErrorBox error={error} />}
      </div>
      <WeakenModal items={pending} busy={busy} onOk={() => void write()} onCancel={() => setPending(null)} />
    </Modal>
  );
}

function GroupTable({ namespace, rows, writable, why, onChanged }: { namespace: string; rows: IpGroupSummary[]; writable: boolean; why: string; onChanged: () => void }) {
  const { backend } = useApp();
  const { t } = useLang();
  const [editing, setEditing] = useState<string | "+new" | null>(null);
  const [error, setError] = useState<ApiError | null>(null);
  const remove = async (g: IpGroupSummary) => {
    setError(null);
    try {
      await backend.deleteIpGroup(namespace, g.metadata.name, g.metadata.resourceVersion ?? "", g.metadata.uid ?? "");
      Message.success(t("已删除", "Deleted"));
      onChanged();
    } catch (e) {
      setError(asApiError(e));
    }
  };
  const columns: ColumnProps<IpGroupSummary>[] = [
    {
      title: t("名称", "Name"),
      render: (_, g) => (
        <span className="acl-gname">
          <span className="acl-gic"><I name="layers" /></span>
          <span className="acl-two"><b>{g.metadata.name}</b>{g.description && <small>{g.description}</small>}</span>
          {g.global && <Badge tone="info" icon={null}>{t("全局", "Global")}</Badge>}
          {g.leftOut && <Tooltip content={t("超出本命名空间 64 个组的上限（最新的不生效），引用它的策略无效、路由回 503", "Past the namespace's 64 groups (the newest do not apply); policies naming it are invalid and their routes answer 503")}><span><Badge tone="bad" icon={null}>{t("未生效", "Left out")}</Badge></span></Tooltip>}
        </span>
      ),
    },
    {
      title: t("内容", "Content"),
      render: (_, g) => (g.entriesUnknown ? <span className="faint">{t("超出缓存上限，打开查看", "Past the cached groups: open to see")}</span> : g.entries === 0 ? <span className="faint">{t("空组", "Empty")}</span> : (
        <span className="acl-gchips">
          {g.sample.map((m) => <span key={m} className="acl-mini mono">{m}</span>)}
          {g.entries > g.sample.length && <span className="faint">{t(`等共 ${g.entries} 个`, `${g.entries} in all`)}</span>}
        </span>
      )),
    },
    {
      title: t("被引用", "Used by"),
      align: "right",
      width: 110,
      render: (_, g) => (g.usedByCount > 0
        ? <Tooltip content={<span className="pre">{usedText(g, t)}</span>}><span className="num">{t(`${g.usedByCount} 处`, `${g.usedByCount}`)}</span></Tooltip>
        : <span className="faint">{t("未引用", "Unused")}</span>),
    },
    { title: t("创建", "Created"), width: 120, render: (_, g) => (g.metadata.creationTimestamp ? <When iso={g.metadata.creationTimestamp} /> : <span className="faint">—</span>) },
    {
      title: "",
      width: 150,
      align: "right",
      render: (_, g) => (
        <span className="acl-row-act">
          <CopyButton text={g.metadata.name} label={t("复制组名", "Copy the name")} />
          {writable ? (
            <>
              <Button size="mini" type="text" onClick={() => setEditing(g.metadata.name)}>{t("编辑", "Edit")}</Button>
              {g.usedByCount > 0 ? (
                <Tooltip content={t("还有访问策略引用它，先从策略里移除", "Access policies still name it; remove it from them first")}><span><Button size="mini" type="text" status="danger" disabled>{t("删除", "Delete")}</Button></span></Tooltip>
              ) : (
                <Popconfirm title={t(`删除 IP 组 ${g.metadata.name}？`, `Delete IP group ${g.metadata.name}?`)} okText={t("删除", "Delete")} cancelText={t("取消", "Cancel")} onOk={() => remove(g)}>
                  <Button size="mini" type="text" status="danger">{t("删除", "Delete")}</Button>
                </Popconfirm>
              )}
            </>
          ) : (
            <Tooltip content={why}><span className="faint"><I name="lock" /></span></Tooltip>
          )}
        </span>
      ),
    },
  ];
  return (
    <>
      <div className="toolbar">
        <span className="faint acl-hint">{t("访问策略按名字引用 IP 组，改一处，引用它的策略一起更新", "Access policies name IP groups, so one change reaches every policy naming them")}</span>
        <span className="grow" />
        {writable
          ? <Button size="small" type="primary" icon={<I name="plus" />} disabled={rows.length >= MAX_GROUPS} onClick={() => setEditing("+new")}>{t("新建 IP 组", "New IP group")}</Button>
          : <Tooltip content={why}><span className="faint"><I name="lock" />{t("只读", "Read-only")}</span></Tooltip>}
      </div>
      {error && <ErrorBox error={error} />}
      {rows.length >= MAX_GROUPS && <p className="faint acl-hint">{t(`本命名空间已有 ${rows.length} 个 IP 组，达到上限 ${MAX_GROUPS}。`, `This namespace holds ${rows.length} IP groups, the most it may (${MAX_GROUPS}).`)}</p>}
      <Table rowKey={(g: IpGroupSummary) => g.metadata.name} data={rows} pagination={false} border={false} columns={columns}
        noDataElement={<Empty>{t("还没有 IP 组。把办公出口、合作方回调这类地址放进一个组，访问策略里按名字引用。", "No IP groups yet. Put addresses such as office exits or partner callbacks in a group and name it in access policies.")}</Empty>} />
      {editing === "+new" && <GroupModal namespace={namespace} group={null} onClose={() => setEditing(null)} onSaved={onChanged} />}
      {editing !== null && editing !== "+new" && <GroupEdit namespace={namespace} name={editing} onClose={() => setEditing(null)} onSaved={onChanged} />}
    </>
  );
}

function GlobalSummary({ rows }: { rows: GlobalIpGroup[] }) {
  const { t } = useLang();
  return rows.length === 0 ? <Empty>{t("没有全局 IP 组。", "No global IP groups.")}</Empty> : (
    <Table rowKey="name" data={rows} pagination={false} border={false} columns={[
      { title: t("名称", "Name"), render: (_, g: GlobalIpGroup) => <span className="acl-two"><b>{g.name}</b>{g.description && <small>{g.description}</small>}</span> },
      { title: t("条目数", "Entries"), align: "right", width: 100, render: (_, g: GlobalIpGroup) => <span className="num">{g.entries}</span> },
      { title: "", width: 60, align: "right", render: (_, g: GlobalIpGroup) => <CopyButton text={g.name} label={t("复制组名", "Copy the name")} /> },
    ]} />
  );
}

export function IpGroups() {
  const { t } = useLang();
  const { backend, namespace, info, account } = useApp();
  const writable = info.writable;
  const own = useLoad(() => backend.listIpGroups(namespace), [backend, namespace]);
  // The global groups: in full for whoever may read the control plane's namespace, by
  // name and count for everyone else (the server holds the line; this only picks the view).
  const global = useLoad(async () => {
    const sum = await backend.globalIpGroups();
    if (!sum.namespace || sum.namespace === namespace) return { ns: sum.namespace, sum, full: null };
    if (account && !isGlobalAdmin(account, false)) return { ns: sum.namespace, sum, full: null };
    try {
      return { ns: sum.namespace, sum, full: (await backend.listIpGroups(sum.namespace)).items };
    } catch (e) {
      if (asApiError(e).status === 403) return { ns: sum.namespace, sum, full: null };
      throw e;
    }
  }, [backend, namespace, account]);
  const readOnly = readOnlyText(info, t);
  const globalWritable = writable && (account === null || isGlobalAdmin(account, false));
  return (
    <>
      <Panel title={t(`本命名空间（${namespace}）的 IP 组`, `IP groups of ${namespace}`)} sub={t("只有本命名空间的访问策略能引用", "Only this namespace's access policies can name them")} flush>
        <Async state={own}>
          {(l) => (
            <>
              {l.truncated && <p className="faint acl-hint">{t("组太多，只读了前 10 页。", "Too many groups; only the first 10 pages were read.")}</p>}
              <GroupTable namespace={namespace} rows={l.items} writable={writable} why={readOnly} onChanged={own.reload} />
            </>
          )}
        </Async>
      </Panel>
      <Async state={global}>
        {(g) => !g.ns || g.ns === namespace ? null : (
          <Panel title={t("全局 IP 组", "Global IP groups")} sub={t(`在控制面命名空间 ${g.ns} 里，所有命名空间的访问策略都能引用；只有全部命名空间的管理员能改`, `In the control plane's namespace ${g.ns}; access policies of every namespace can name them, and only administrators of all namespaces change them`)} flush>
            {g.full
              ? <GroupTable namespace={g.ns} rows={g.full} writable={globalWritable} why={t("只有全部命名空间的管理员能改全局组", "Only administrators of all namespaces change global groups")} onChanged={global.reload} />
              : <><p className="faint acl-hint">{t("这里只列名字与条目数；被引用后，组里的地址会出现在引用方的路由视图与策略状态里，不是保密信息。", "Names and counts only here; once named, a group's addresses show in the referring routes' views and policy status, so they are not secret.")}</p><GlobalSummary rows={g.sum.items} /></>}
          </Panel>
        )}
      </Async>
    </>
  );
}
