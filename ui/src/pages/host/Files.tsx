import { Alert, Button, Checkbox, Input, Message, Modal, Table, Tooltip } from "@arco-design/web-react";
import { useState } from "react";
import type { HostFile, HostFileKind, HostRelaxation } from "../../api/types.ts";
import { PROBLEM_RELAXES } from "../../api/backend.ts";
import { HOST_FILE_NAME } from "../../api/http.ts";
import { I } from "../../components/icons.tsx";
import { Async, Badge, Drawer, Empty, Panel, Tip } from "../../components/ui.tsx";
import { asApiError, useApp, useLoad } from "../../lib/app.tsx";
import { useLang } from "../../lib/i18n.tsx";
import { expiryOf } from "./model.ts";
import { MAX_REASON, reasonProblem } from "../settings/defaults.ts";

// Uploaded certificates (with their keys, never shown again) and CA files. Listeners and
// backends name only these from the console; uploading is immediate, and a file in use
// cannot be deleted.

type T = (zh: string, en: string) => string;

export function HostFiles({ canWrite }: { canWrite: boolean }) {
  return (
    <>
      <FileList kind="certificates" canWrite={canWrite} />
      <FileList kind="cas" canWrite={canWrite} />
    </>
  );
}

function Expiry({ f, now }: { f: HostFile; now: number }) {
  const { t } = useLang();
  const e = expiryOf(f.notAfter, now);
  if (e.tone === "unknown") return <span className="faint">—</span>;
  const text = (e.days ?? 0) < 0 ? t("已过期", "Expired") : t(`${e.days} 天后到期`, `${e.days} days left`);
  const tone = e.tone === "bad" ? "bad" : e.tone === "warn" ? "warn" : "good";
  return <Tooltip content={f.notAfter}><span><Badge tone={tone} icon={null}>{text}</Badge></span></Tooltip>;
}

function FileList({ kind, canWrite }: { kind: HostFileKind; canWrite: boolean }) {
  const { t } = useLang();
  const { backend } = useApp();
  const list = useLoad(() => backend.hostFiles(kind), [backend, kind]);
  const [upload, setUpload] = useState<{ name?: string } | null>(null);
  const [now] = useState(() => Date.now());
  const certs = kind === "certificates";

  const remove = (f: HostFile) => {
    Modal.confirm({
      title: t(`删除 ${f.name}？`, `Delete ${f.name}?`),
      content: certs ? t("证书和私钥从主机上删除，不能恢复。", "The certificate and its key are deleted from the host; this cannot be undone.") : t("CA 文件从主机上删除，不能恢复。", "The CA file is deleted from the host; this cannot be undone."),
      okButtonProps: { status: "danger" },
      onOk: async () => {
        try {
          await backend.deleteHostFile(kind, f.name);
          Message.success(t("已删除", "Deleted"));
          list.reload();
        } catch (e) {
          const err = asApiError(e);
          if (err.status === 409) Message.error(t(`还在用，不能删除：${err.message}`, `In use, not deleted: ${err.message}`));
          else Message.error(err.message);
        }
      },
    });
  };

  return (
    <Panel
      className="host-gap"
      title={certs ? t("服务器证书", "Server certificates") : t("后端 CA", "Backend CAs")}
      sub={certs ? t("HTTPS 监听器用的证书链与私钥；私钥上传后不再显示。", "Chains and keys for HTTPS listeners; a key is never shown once uploaded.") : t("校验后端 HTTPS 证书用的 CA。", "CAs that check backends' HTTPS certificates.")}
      actions={canWrite && <Button size="small" type="primary" icon={<I name="plus" />} onClick={() => setUpload({})}>{t("上传", "Upload")}</Button>}
      flush
    >
      <Async state={list}>
        {(d) => d.items.length === 0 ? (
          <Empty kind="quiet">{certs ? t("还没有上传证书。", "No certificates uploaded yet.") : t("还没有上传 CA。", "No CAs uploaded yet.")}</Empty>
        ) : (
          <Table
            size="small"
            rowKey="name"
            pagination={false}
            data={d.items}
            columns={[
              { title: t("名字", "Name"), render: (_, f: HostFile) => <b className="mono">{f.name}</b> },
              {
                title: certs ? t("域名", "Names") : t("主体", "Subject"),
                render: (_, f: HostFile) => <span className="mono host-wrap">{(certs ? f.dnsNames : f.subjects)?.join(", ") || "—"}</span>,
              },
              { title: t("到期", "Expiry"), render: (_, f: HostFile) => <Expiry f={f} now={now} /> },
              {
                title: t("被引用", "Used by"),
                render: (_, f: HostFile) => f.usedBy?.length ? <span className="mono host-wrap">{f.usedBy.join(", ")}</span> : <span className="faint">{t("未使用", "Unused")}</span>,
              },
              ...(canWrite ? [{
                title: "",
                align: "right" as const,
                render: (_: unknown, f: HostFile) => (
                  <span className="nowrap">
                    <Button size="mini" type="text" onClick={() => setUpload({ name: f.name })}>{t("替换", "Replace")}</Button>
                    <Tooltip content={f.usedBy?.length ? t("还在用，先从监听器或后端里去掉", "In use; take it out of the listeners or backends first") : undefined}>
                      <span><Button size="mini" type="text" status="danger" disabled={(f.usedBy?.length ?? 0) > 0} onClick={() => remove(f)}>{t("删除", "Delete")}</Button></span>
                    </Tooltip>
                  </span>
                ),
              }] : []),
            ]}
          />
        )}
      </Async>
      {upload && (
        <UploadDrawer kind={kind} name={upload.name} taken={list.data?.items.map((f) => f.name) ?? []} t={t}
          onClose={() => setUpload(null)} onDone={() => { setUpload(null); list.reload(); }} />
      )}
    </Panel>
  );
}

// PEM text pasted or read from a chosen file; the browser reads it, nothing leaves until
// the upload.
function PemField({ label, value, onChange, t }: { label: string; value: string; onChange: (v: string) => void; t: T }) {
  const pick = (e: React.ChangeEvent<HTMLInputElement>) => {
    const f = e.target.files?.[0];
    e.target.value = "";
    if (!f) return;
    if (f.size > 1 << 20) {
      Message.error(t("文件超过 1 MiB，不像是 PEM 证书或私钥。", "Over 1 MiB; not a PEM certificate or key."));
      return;
    }
    void f.text().then(onChange);
  };
  return (
    <label className="host-f">
      <span>{label}</span>
      <Input.TextArea className="mono host-pem ta-grow" value={value} onChange={onChange} placeholder="-----BEGIN …-----" />
      <span><input type="file" accept=".pem,.crt,.cer,.key" onChange={pick} /></span>
    </label>
  );
}

function UploadDrawer({ kind, name: fixed, taken, t, onClose, onDone }: { kind: HostFileKind; name?: string; taken: string[]; t: T; onClose: () => void; onDone: () => void }) {
  const { backend } = useApp();
  const certs = kind === "certificates";
  const [name, setName] = useState(fixed ?? "");
  const [cert, setCert] = useState("");
  const [key, setKey] = useState("");
  const [busy, setBusy] = useState(false);
  const [problems, setProblems] = useState<string[]>([]);
  // Set when the server says replacing this file relaxes what the file in effect checks.
  const [relaxations, setRelaxations] = useState<HostRelaxation[] | null>(null);
  const [confirm, setConfirm] = useState(false);
  const [reason, setReason] = useState("");
  const reasonIssue = relaxations ? reasonProblem(reason, t) : null;
  const nameIssue = !HOST_FILE_NAME.test(name)
    ? t("名字只能用小写字母、数字和连字符，最长 63 个字符", "Lower-case letters, digits and hyphens, at most 63")
    : !fixed && taken.includes(name) ? t("这个名字已经有了；要换内容请用「替换」", "Taken; use Replace to change its content") : null;
  const ok = nameIssue === null && cert.trim() !== "" && (!certs || key.trim() !== "") && (!relaxations || (confirm && reasonIssue === null));

  const send = async () => {
    setBusy(true);
    setProblems([]);
    let keep = false;
    try {
      await backend.putHostFile(kind, name, {
        certificate: cert,
        ...(certs ? { privateKey: key } : {}),
        ...(relaxations ? { confirmRelax: true, reason: reason.trim() } : {}),
      });
      Message.success(fixed ? t("已替换；引用它的监听器或后端随即用上新文件", "Replaced; listeners or backends naming it use the new file at once") : t("已上传", "Uploaded"));
      onDone();
    } catch (e) {
      const err = asApiError(e);
      if (err.type === PROBLEM_RELAXES) {
        // Kept for the resend once confirmed; the drawer still holds what was typed.
        keep = true;
        setRelaxations(err.relaxations ?? []);
        setConfirm(false);
      } else if (err.status === 422) setProblems(err.problems.length ? err.problems : [err.message]);
      else if (err.status === 413) setProblems([t("文件太大。", "Too large.")]);
      else if (err.status === 403) setProblems([t("只有管理员账号能上传。", "Only an administrator account may upload.")]);
      else setProblems([err.message]);
    } finally {
      setBusy(false);
      // The key is not kept in the page once sent, unless it is to be sent again at once.
      if (!keep) setKey("");
    }
  };

  return (
    <Drawer
      title={fixed ? <>{t("替换", "Replace")} · <span className="mono">{fixed}</span></> : certs ? t("上传证书", "Upload a certificate") : t("上传 CA", "Upload a CA")}
      onClose={onClose}
      footer={
        <div className="host-actions">
          <Button type="primary" loading={busy} disabled={!ok} onClick={send}>{fixed ? t("替换", "Replace") : t("上传", "Upload")}</Button>
          <Button onClick={onClose}>{t("取消", "Cancel")}</Button>
        </div>
      }
    >
      <label className="host-f">
        <span>{t("名字", "Name")}</span>
        <Input className="mono" value={name} disabled={Boolean(fixed)} onChange={(v) => setName(v.trim())} />
        {name && nameIssue && <span className="faint">{nameIssue}</span>}
      </label>
      <PemField label={certs ? t("证书链（PEM，服务器证书在前）", "Chain (PEM, the server's certificate first)") : t("CA 证书（PEM）", "CA certificates (PEM)")} value={cert} onChange={setCert} t={t} />
      {certs && <PemField label={t("私钥（PEM）", "Private key (PEM)")} value={key} onChange={setKey} t={t} />}
      {certs && <p className="faint host-note">{t("私钥只写不读", "The key is write-only")}<Tip>{t("控制面检查证书能解析、私钥与证书匹配；私钥存成权限 0600 的文件，界面与接口都不再返回它。", "The control plane checks the chain parses and the key matches; the key is kept in a 0600 file, and neither the console nor the API returns it.")}</Tip></p>}
      {relaxations && (
        <>
          <Alert type="warning" title={t("这个文件正被使用，替换会改变校验", "This file is in use; replacing it changes what is checked")}
            content={<ul className="host-list host-scroll">{relaxations.map((r, i) => <li key={i}><span className="mono">{r.where}</span>{t("：", ": ")}{r.what}</li>)}</ul>} />
          <Checkbox checked={confirm} onChange={setConfirm}>{t("我确认要替换，原因记进审计日志", "I mean to replace it; the reason goes into the audit log")}</Checkbox>
          <Input.TextArea className="ta-grow" value={reason} onChange={setReason} maxLength={MAX_REASON} placeholder={t("原因", "Reason")} />
          {reasonIssue && confirm && <span className="faint">{reasonIssue}</span>}
        </>
      )}
      {problems.length > 0 && <ul className="host-list host-bad">{problems.map((p) => <li key={p}>{p}</li>)}</ul>}
    </Drawer>
  );
}
