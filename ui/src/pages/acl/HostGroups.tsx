import { Alert, Button, Input, Modal, Table, Tooltip } from "@arco-design/web-react";
import { useState } from "react";
import { I } from "../../components/icons.tsx";
import { Badge, Empty, Tip } from "../../components/ui.tsx";
import { useLang } from "../../lib/i18n.tsx";
import type { HostDoc, HostIpGroup } from "../host/model.ts";
import { HostDocEdit } from "../settings/hostSettings.tsx";
import { parseEntries } from "./groups.ts";
import { groupsOf, hostGroupProblems, MAX_HOST_DESCRIPTION, MAX_HOST_GROUPS, nameProblem, putGroup, removeGroup, usesOf, type Use } from "./hostGroups.ts";

// The host edition's IP groups, kept in the configuration file and saved with it: shown under
// Settings · Protection and under Access lists · IP groups alike.

type T = (zh: string, en: string) => string;

export function HostGroups() {
  const { t } = useLang();
  return (
    <HostDocEdit
      title={t("IP 组", "IP groups")}
      sub={t("写在主机配置文件里；网关与路由的放行、拒绝名单按名字引用", "Kept in the host configuration file; gateways' and routes' allow and deny lists name them")}
      edit={(doc, set, canWrite) => <GroupList doc={doc} set={set} canWrite={canWrite} />}
    />
  );
}

function usesText(uses: Use[], t: T): string {
  return uses.map((u) => (u.list === "allow" ? t(`${u.where}（放行）`, `${u.where} (allow)`) : t(`${u.where}（拒绝）`, `${u.where} (deny)`))).join(t("、", ", "));
}

function GroupList({ doc, set, canWrite }: { doc: HostDoc; set: (d: HostDoc) => void; canWrite: boolean }) {
  const { t } = useLang();
  const groups = groupsOf(doc);
  const [editing, setEditing] = useState<number | "new" | null>(null);
  return (
    <>
      <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 12, marginBottom: 12 }}>
        <span className="faint">{t(`共 ${groups.length} 个组，最多 ${MAX_HOST_GROUPS} 个；在「站点与路由」编辑网关或路由时引用。`, `${groups.length} groups of at most ${MAX_HOST_GROUPS}; name them when editing a gateway or route under Sites and routes.`)}</span>
        {canWrite && <Button size="small" type="primary" icon={<I name="plus" />} disabled={groups.length >= MAX_HOST_GROUPS} onClick={() => setEditing("new")}>{t("新建 IP 组", "New IP group")}</Button>}
      </div>
      {groups.length === 0 ? <Empty>{t("还没有 IP 组。", "No IP groups yet.")}</Empty> : (
        <Table<HostIpGroup> rowKey="name" data={groups} pagination={false} border={false} columns={[
          { title: t("名称", "Name"), render: (_, g) => <span className="set-name"><b className="mono">{g.name}</b>{g.description && <span className="dim">{g.description}</span>}</span> },
          { title: t("条目数", "Entries"), width: 100, render: (_, g) => <span className="num">{g.entries?.length ?? 0}</span> },
          { title: t("引用", "Named by"), render: (_, g) => {
            const uses = usesOf(doc, g.name);
            return uses.length === 0 ? <span className="faint">{t("没有引用", "Not named")}</span> : (
              <span className="set-chips">{uses.map((u) => <Badge key={`${u.where}-${u.list}`} tone={u.list === "allow" ? "good" : "bad"}>{u.where} · {u.list === "allow" ? t("放行", "allow") : t("拒绝", "deny")}</Badge>)}</span>
            );
          } },
          { title: "", width: 160, align: "right", render: (_, g, i) => canWrite && (
            <span className="set-actions">
              <Button size="small" type="text" icon={<I name="sliders" />} onClick={() => setEditing(i)}>{t("编辑", "Edit")}</Button>
              <DeleteButton uses={usesOf(doc, g.name)} onDelete={() => set(removeGroup(doc, i))} t={t} />
            </span>
          ) },
        ]} />
      )}
      {editing !== null && (
        <GroupModal doc={doc} index={editing === "new" ? null : editing}
          onClose={() => setEditing(null)}
          onDone={(g) => { set(putGroup(doc, editing === "new" ? null : editing, g)); setEditing(null); }} />
      )}
    </>
  );
}

// A group a list names cannot go: the control plane would refuse the whole file.
function DeleteButton({ uses, onDelete, t }: { uses: Use[]; onDelete: () => void; t: T }) {
  if (uses.length > 0) {
    return (
      <Tooltip content={t(`还被这些名单引用，先在「站点与路由」里去掉：${usesText(uses, t)}`, `Still named by these lists; remove it under Sites and routes first: ${usesText(uses, t)}`)}>
        <span><Button size="small" type="text" status="danger" disabled>{t("删除", "Delete")}</Button></span>
      </Tooltip>
    );
  }
  return <Button size="small" type="text" status="danger" onClick={onDelete}>{t("删除", "Delete")}</Button>;
}

function GroupModal({ doc, index, onClose, onDone }: { doc: HostDoc; index: number | null; onClose: () => void; onDone: (g: HostIpGroup) => void }) {
  const { t } = useLang();
  const old = index === null ? undefined : groupsOf(doc)[index];
  const [name, setName] = useState(old?.name ?? "");
  const [description, setDescription] = useState(old?.description ?? "");
  const [text, setText] = useState((old?.entries ?? []).join("\n"));
  const entries = parseEntries(text);
  const taken = groupsOf(doc).filter((_, i) => i !== index).map((g) => g.name);
  const nameIssue = old ? null : nameProblem(name, taken, t);
  const problems = hostGroupProblems({ name, description, entries }, t);
  const uses = old ? usesOf(doc, old.name) : [];
  const ok = nameIssue === null && problems.length === 0;
  return (
    <Modal visible title={old ? t(`编辑 IP 组 ${old.name}`, `Edit IP group ${old.name}`) : t("新建 IP 组", "New IP group")} onCancel={onClose} unmountOnExit
      okText={t("确定", "OK")} cancelText={t("取消", "Cancel")} okButtonProps={{ disabled: !ok }} onOk={() => onDone({ name: old?.name ?? name, description: description.trim(), entries })} style={{ width: 560 }}>
      <div className="set-form">
        <label className="set-f"><span>{t("名称", "Name")}<Tip>{old ? t("名单按名字引用它，名称不能改。", "Lists name it, so the name stays.") : t("小写字母、数字与 -。", "Lowercase letters, digits and -.")}</Tip></span>
          <Input size="small" className="mono" value={name} disabled={Boolean(old)} maxLength={63} onChange={setName} placeholder="office-egress" />
          {!old && name && nameIssue && <span className="set-err">{nameIssue}</span>}
        </label>
        <label className="set-f"><span>{t("说明", "Description")}</span>
          <Input size="small" value={description} maxLength={MAX_HOST_DESCRIPTION} showWordLimit onChange={setDescription} />
        </label>
        <label className="set-f"><span>{t("地址", "Addresses")} <span className="faint">{t(`（${entries.length} 条）`, `(${entries.length})`)}</span><Tip>{t("每行一个地址或网段，空格与逗号也算分隔，最多 1024 条。", "An address or range a line; spaces and commas separate too; at most 1024.")}</Tip></span>
          <Input.TextArea className="mono ta-grow" value={text} onChange={setText} placeholder={"203.0.113.0/24\n2001:db8::/32"} />
        </label>
        {uses.length > 0 && <Alert type="info" content={t(`被这些名单引用，改动随文件一起生效；给放行组加地址、从拒绝组删地址算放宽，保存时要填原因：${usesText(uses, t)}`, `Named by these lists; a change takes effect with the file. Adding to an allowed group or removing from a denied one relaxes, and a save takes a reason: ${usesText(uses, t)}`)} />}
        {problems.length > 0 && <Alert type="error" content={<ul className="set-list">{problems.map((p) => <li key={p}>{p}</li>)}</ul>} />}
      </div>
    </Modal>
  );
}
