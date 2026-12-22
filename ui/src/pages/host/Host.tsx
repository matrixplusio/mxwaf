import { Alert, Button, Checkbox, Input, Message, Modal } from "@arco-design/web-react";
import { useEffect, useRef, useState } from "react";
import type { HostConfig, HostConfigCheck } from "../../api/types.ts";
import { Async, Empty, PageHead, PageTabs, Panel } from "../../components/ui.tsx";
import { asApiError, isGlobalAdmin, useApp, useLoad } from "../../lib/app.tsx";
import { PROBLEM_RELAXES } from "../../api/backend.ts";
import { useLang } from "../../lib/i18n.tsx";
import { href, type Tab } from "../../lib/route.ts";
import { setUnsaved } from "../../lib/unsaved.ts";
import { MAX_REASON, reasonProblem } from "../settings/defaults.ts";
import { HostFiles } from "./Files.tsx";
import { HostHistory } from "./History.tsx";
import { asDoc, changeCount, sameDoc, type HostDoc } from "./model.ts";
import { Sites } from "./Sites.tsx";
import { writtenNote } from "./written.ts";
import "./host.css";

// The host edition's configuration file (docs/design/host.md, section 3). Every account reads
// it; an administrator's session changes it here, in the browser, and sends the whole
// document over the digest it read. The control plane checks it as it would take effect,
// and a change that relaxes protection takes a confirmation and a reason.

export function Host({ tab }: { tab: Tab<"host"> }) {
  const { t } = useLang();
  const { backend, info, account, demo } = useApp();
  const config = useLoad(() => backend.hostConfig(), [backend]);

  if (!info.hostConfig) {
    return (
      <Panel title={t("站点与路由", "Sites and routes")}>
        <Empty kind="quiet">{t("这个控制面不是主机版，或没有打开界面写入。", "This control plane is not the host edition, or writes from the console are off.")}</Empty>
      </Panel>
    );
  }
  // Writes need the session of an administrator of all namespaces (the server checks again);
  // a token's caller is refused.
  const canWrite = isGlobalAdmin(account, demo);
  return (
    <>
      <PageHead
        title={t("站点与路由", "Sites and routes")}
        sub={t("主机版的配置都在 /etc/mxwaf/mxwaf.json 一个文件里；这里的修改写回这个文件，手工编辑也照样有效。", "On a host the configuration is the one file /etc/mxwaf/mxwaf.json; changes here are written back to it, and editing it by hand still works.")}
      />
      <PageTabs active={tab} items={[
        { key: "sites", label: t("站点", "Sites"), href: href.host("sites") },
        { key: "files", label: t("证书", "Certificates"), href: href.host("files") },
        { key: "history", label: t("历史版本", "History"), href: href.host("history") },
      ]} />
      <Async state={config}>
        {(c) => (
          <>
            <Standing config={c} />
            {tab === "sites" && <Editor config={c} canWrite={canWrite} reload={config.reload} />}
            {tab === "files" && <HostFiles canWrite={canWrite} />}
            {tab === "history" && <HostHistory config={c} canWrite={canWrite} reload={config.reload} />}
          </>
        )}
      </Async>
    </>
  );
}

// Whether the file as it is now is the one in effect.
export function Standing({ config }: { config: HostConfig }) {
  const { t } = useLang();
  if (config.inEffect === false) {
    return (
      <Alert type="error" className="host-gap"
        content={<>{t("文件现在的内容没有生效，网关仍在用上一份：", "The file as it is now was refused; the gateway still runs the one before: ")}<span className="mono">{config.problem ?? ""}</span></>} />
    );
  }
  return null;
}

function Editor({ config, canWrite, reload }: { config: HostConfig; canWrite: boolean; reload: () => void }) {
  const { t } = useLang();
  const loaded = config.document ? asDoc(config.document) : null;
  const [draft, setDraft] = useState<HostDoc | null>(loaded);
  const [ask, setAsk] = useState(0);
  useEffect(() => setDraft(config.document ? asDoc(config.document) : null), [config]);
  const unsaved = loaded !== null && draft !== null && !sameDoc(draft, loaded);
  useEffect(() => setUnsaved(unsaved), [unsaved]);
  useEffect(() => () => setUnsaved(false), []);

  if (!loaded || !draft) {
    return (
      <Panel title={t("配置文件", "The file")}>
        <Alert type="warning" content={config.document === null
          ? t("文件不是合法的 JSON，界面无法编辑；请在主机上修好它。", "The file is not JSON; the console cannot edit it. Fix it on the host.")
          : t("文件的结构界面认不出（gateways 不是列表，或监听器缺名字、端口），只能在主机上手工编辑。", "The console does not follow this file's shape (gateways is not a list, or a listener lacks a name or port); edit it by hand on the host.")} />
        <pre className="host-raw mono">{config.raw ?? JSON.stringify(config.document, null, 2)}</pre>
      </Panel>
    );
  }
  const dirty = !sameDoc(draft, loaded);
  return (
    <>
      {canWrite && dirty && <Pending count={changeCount(draft, loaded)} onSave={() => setAsk((n) => n + 1)} />}
      <Sites doc={draft} canWrite={canWrite} dirty={dirty} onChange={setDraft} />
      {canWrite && <SaveBar draft={draft} dirty={dirty} base={config.digest} ask={ask} onDiscard={() => setDraft(loaded)} reload={reload} />}
    </>
  );
}

// Stays at the top while the page holds edits: closing a drawer with 暂存 only keeps them
// here, and a drawer opened again shows them as if they were saved.
function Pending({ count, onSave }: { count: number; onSave: () => void }) {
  const { t } = useLang();
  return (
    <Alert type="warning" className="host-pending"
      content={t(`有 ${count} 处改动还没保存，离开这一页就会丢掉。`, `${count} change${count === 1 ? "" : "s"} not saved yet; leaving this page drops ${count === 1 ? "it" : "them"}.`)}
      action={<Button size="small" type="primary" onClick={onSave}>{t("检查并保存", "Check and save")}</Button>} />
  );
}

// Check, confirm what relaxes, write. The server checks again on the write; a file changed
// on the host since it was read is never written over.
export function SaveBar({ draft, dirty, base, ask = 0, onDiscard, reload }: { draft: HostDoc; dirty: boolean; base: string; ask?: number; onDiscard: () => void; reload: () => void }) {
  const { t } = useLang();
  const { backend } = useApp();
  const [checked, setChecked] = useState<HostConfigCheck | null>(null);
  const [busy, setBusy] = useState(false);
  const [confirm, setConfirm] = useState(false);
  const [reason, setReason] = useState("");
  const bar = useRef<HTMLDivElement>(null);
  useEffect(() => {
    setChecked(null);
    setConfirm(false);
  }, [draft]);

  const relaxes = (checked?.relaxations.length ?? 0) > 0;
  const reasonIssue = relaxes ? reasonProblem(reason, t) : null;

  const check = async () => {
    setBusy(true);
    try {
      setChecked(await backend.checkHostConfig(draft));
    } catch (e) {
      Message.error(asApiError(e).message);
    } finally {
      setBusy(false);
    }
  };

  const save = async () => {
    setBusy(true);
    try {
      const w = await backend.putHostConfig({ document: draft, base, ...(relaxes ? { confirmRelax: true, reason: reason.trim() } : {}) });
      const note = writtenNote(w, t);
      Message[note.level](note.text);
      setReason("");
      reload();
    } catch (e) {
      const err = asApiError(e);
      if (err.status === 422) setChecked({ problems: err.problems.length ? err.problems : [err.message], relaxations: [] });
      else if (err.type === PROBLEM_RELAXES) {
        // The server's list, judged under its write lock, replaces what the check showed.
        setChecked(err.relaxations?.length ? { problems: [], relaxations: err.relaxations } : null);
        setConfirm(false);
        Message.warning(t("这次修改会放宽防护：请重新检查、确认并填写原因。", "The change relaxes protection: check it again, confirm and give a reason."));
      } else if (err.status === 409) {
        Modal.warning({
          title: t("没有保存", "Not saved"),
          content: t("打开页面后配置文件被改过（可能是别人或手工改的），刷新后重做这次修改。刷新会丢掉这里暂存的改动。", "The file changed after this page read it (someone else, or an edit by hand). Refresh and make this change again; refreshing drops the changes kept here."),
          okText: t("刷新", "Refresh"),
          onOk: reload,
        });
      } else if (err.status === 403) Message.error(t("只有管理全部命名空间的管理员账号能修改配置；令牌登录只读。", "Only an administrator account of all namespaces may change the file; a token reads only."));
      else if (err.status === 413) Message.error(t("配置文件超过允许的大小。", "The file is larger than allowed."));
      else Message.error(err.message);
    } finally {
      setBusy(false);
    }
  };

  // The banner's button: bring the bar into view and check, as its own first button does.
  const asked = useRef(ask);
  useEffect(() => {
    if (ask === asked.current) return;
    asked.current = ask;
    bar.current?.scrollIntoView({ behavior: "smooth", block: "nearest" });
    if (!checked && !busy) void check();
  }, [ask]);

  if (!dirty) return null;
  const canSave = checked !== null && checked.problems.length === 0 && (!relaxes || (confirm && reasonIssue === null));
  return (
    <Panel title={t("保存修改", "Save the changes")} className="host-save">
      <div className="host-form" ref={bar}>
        {checked && checked.problems.length > 0 && (
          <Alert type="error" content={<ul className="host-list host-scroll">{checked.problems.map((p, i) => <li key={i} className="mono">{p}</li>)}</ul>} />
        )}
        {checked && checked.problems.length === 0 && !relaxes && <Alert type="success" content={t("检查通过，没有放宽防护。", "Checked; nothing is relaxed.")} />}
        {relaxes && checked && (
          <>
            <Alert type="warning" title={t("这次修改会放宽防护", "This change relaxes protection")}
              content={<ul className="host-list host-scroll">{checked.relaxations.map((r, i) => <li key={i}><span className="mono">{r.where}</span>{t("：", ": ")}{r.what}</li>)}</ul>} />
            <Checkbox checked={confirm} onChange={setConfirm}>{t("我确认要放宽，原因写在下面并记进审计日志", "I mean to relax it; the reason below goes into the audit log")}</Checkbox>
            <Input.TextArea className="ta-grow" value={reason} onChange={setReason} maxLength={MAX_REASON} placeholder={t("原因", "Reason")} />
            {reasonIssue && confirm && <span className="faint">{reasonIssue}</span>}
          </>
        )}
        <div className="host-actions">
          <Button type="primary" loading={busy} onClick={checked ? save : check} disabled={checked !== null && !canSave}>
            {checked ? t("保存并生效", "Save and apply") : t("检查并保存", "Check and save")}
          </Button>
          <Button type="text" onClick={onDiscard}>{t("撤销修改", "Discard changes")}</Button>
          <span className="faint">{t("保存前先由控制面按生效时的样子检查；旧文件留在历史版本里，可以回退。", "The control plane checks it as it would take effect before it is saved; the old file stays under History, to go back to.")}</span>
        </div>
      </div>
    </Panel>
  );
}
