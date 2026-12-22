import { Alert, Button, Checkbox, Input, Message, Modal, Table } from "@arco-design/web-react";
import { useState } from "react";
import type { HostConfig, HostConfigCheck, HostConfigHistoryEntry } from "../../api/types.ts";
import { Async, Empty, Panel } from "../../components/ui.tsx";
import { asApiError, useApp, useLoad } from "../../lib/app.tsx";
import { PROBLEM_RELAXES } from "../../api/backend.ts";
import { useLang } from "../../lib/i18n.tsx";
import { MAX_REASON, formatBytes, reasonProblem } from "../settings/defaults.ts";
import { When } from "../settings/parts.tsx";
import { writtenNote } from "./written.ts";

// The files writes replaced, newest first. Each can be looked at and written back; going back
// is a write like any other, checked against the file in effect, and one that relaxes
// protection takes a confirmation and a reason.

export function HostHistory({ config, canWrite, reload }: { config: HostConfig; canWrite: boolean; reload: () => void }) {
  const { t } = useLang();
  const { backend } = useApp();
  const list = useLoad(() => backend.hostHistory(), [backend, config.digest]);
  const [open, setOpen] = useState<HostConfigHistoryEntry | null>(null);

  return (
    <Panel className="host-gap" title={t("历史版本", "History")} sub={t("每次经界面写入前的文件，保留最近 50 份。", "The file before each write from the console, the last 50 kept.")} flush>
      <Async state={list}>
        {(d) => d.items.length === 0 ? <Empty kind="quiet">{t("还没有经界面写入过。", "Nothing written from the console yet.")}</Empty> : (
          <Table
            size="small"
            rowKey="id"
            pagination={false}
            data={d.items}
            columns={[
              { title: t("被替换的时间", "Replaced"), render: (_, e: HostConfigHistoryEntry) => <When iso={e.time} /> },
              { title: t("摘要", "Digest"), render: (_, e: HostConfigHistoryEntry) => <span className="mono">{e.digest.slice(0, 12)}</span> },
              { title: t("大小", "Size"), render: (_, e: HostConfigHistoryEntry) => <span className="num">{formatBytes(e.size)}</span> },
              { title: "", align: "right" as const, render: (_, e: HostConfigHistoryEntry) => <Button size="mini" type="text" onClick={() => setOpen(e)}>{t("查看", "View")}</Button> },
            ]}
          />
        )}
      </Async>
      {open && <Kept entry={open} base={config.digest} canWrite={canWrite} onClose={() => setOpen(null)} onRestored={() => { setOpen(null); reload(); list.reload(); }} />}
    </Panel>
  );
}

function Kept({ entry, base, canWrite, onClose, onRestored }: { entry: HostConfigHistoryEntry; base: string; canWrite: boolean; onClose: () => void; onRestored: () => void }) {
  const { t } = useLang();
  const { backend } = useApp();
  const file = useLoad(() => backend.hostHistoryEntry(entry.id), [backend, entry.id]);
  const [checked, setChecked] = useState<HostConfigCheck | null>(null);
  const [confirm, setConfirm] = useState(false);
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const relaxes = (checked?.relaxations.length ?? 0) > 0;
  const reasonIssue = relaxes ? reasonProblem(reason, t) : null;

  const check = async () => {
    setBusy(true);
    try {
      // Judged as the restore is: a kept file may name paths a written document may not.
      setChecked(await backend.checkHostRestore(entry.id));
    } catch (e) {
      const err = asApiError(e);
      Message.error(err.status === 404 ? t("这份历史文件已经不在了。", "That kept file is gone.") : err.message);
    } finally {
      setBusy(false);
    }
  };

  const restore = async () => {
    setBusy(true);
    try {
      const w = await backend.restoreHostConfig(entry.id, base, relaxes ? { reason: reason.trim() } : undefined);
      const note = writtenNote(w, t, true);
      Message[note.level](note.text);
      onRestored();
    } catch (e) {
      const err = asApiError(e);
      if (err.status === 422) setChecked({ problems: err.problems.length ? err.problems : [err.message], relaxations: [] });
      else if (err.type === PROBLEM_RELAXES) {
        // The server's list, judged under its write lock, replaces what the check showed.
        setChecked(err.relaxations?.length ? { problems: [], relaxations: err.relaxations } : null);
        setConfirm(false);
        Message.warning(t("回退会放宽防护：请重新检查、确认并填写原因。", "Going back relaxes protection: check again, confirm and give a reason."));
      } else if (err.status === 409) Message.error(t("打开页面后配置文件被改过（可能是别人或手工改的），请刷新后再回退。", "The file changed after this page read it (someone else, or an edit by hand); refresh and restore again."));
      else if (err.status === 404) Message.error(t("这份历史文件已经不在了。", "That kept file is gone."));
      else Message.error(err.message);
    } finally {
      setBusy(false);
    }
  };

  const canRestore = checked !== null && checked.problems.length === 0 && (!relaxes || (confirm && reasonIssue === null));
  return (
    <Modal
      visible
      style={{ width: 760 }}
      title={<>{t("历史版本", "Kept file")} · <span className="mono">{entry.digest.slice(0, 12)}</span></>}
      onCancel={onClose}
      footer={canWrite ? (
        <>
          <Button onClick={onClose}>{t("关闭", "Close")}</Button>
          <Button type="primary" loading={busy} disabled={!file.data?.document || (checked !== null && !canRestore)} onClick={checked ? restore : check}>
            {checked ? t("回退到这一份", "Go back to this one") : t("检查回退", "Check going back")}
          </Button>
        </>
      ) : <Button onClick={onClose}>{t("关闭", "Close")}</Button>}
    >
      <div className="host-form">
        {checked && checked.problems.length > 0 && <Alert type="error" content={<ul className="host-list host-scroll">{checked.problems.map((p, i) => <li key={i} className="mono">{p}</li>)}</ul>} />}
        {relaxes && checked && (
          <>
            <Alert type="warning" title={t("回退会放宽防护", "Going back relaxes protection")}
              content={<ul className="host-list host-scroll">{checked.relaxations.map((r, i) => <li key={i}><span className="mono">{r.where}</span>{t("：", ": ")}{r.what}</li>)}</ul>} />
            <Checkbox checked={confirm} onChange={setConfirm}>{t("我确认要放宽，原因记进审计日志", "I mean to relax it; the reason goes into the audit log")}</Checkbox>
            <Input.TextArea className="ta-grow" value={reason} onChange={setReason} maxLength={MAX_REASON} placeholder={t("原因", "Reason")} />
            {reasonIssue && confirm && <span className="faint">{reasonIssue}</span>}
          </>
        )}
        <Async state={file}>
          {(f) => <pre className="host-raw mono">{f.raw ?? JSON.stringify(f.document, null, 2)}</pre>}
        </Async>
      </div>
    </Modal>
  );
}
