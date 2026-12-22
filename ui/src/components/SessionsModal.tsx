import { Alert, Button, Modal, Popconfirm, Table, Tag } from "@arco-design/web-react";
import type { ColumnProps } from "@arco-design/web-react/es/Table/interface";
import { useCallback, useEffect, useState } from "react";
import { endOtherSessions, endOwnSession, ownSessions, type OwnSession } from "../api/session.ts";
import { asApiError } from "../lib/app.tsx";
import { useLang } from "../lib/i18n.tsx";
import { When } from "../pages/settings/parts.tsx";
import { browserOf } from "../lib/sessions.ts";

// The account menu's own sessions (section 6e): see where it is signed in, end one or the rest.
// Ending asks no re-authentication: it only tightens.
export function SessionsModal({ csrf, onClose }: { csrf: string; onClose: () => void }) {
  const { t } = useLang();
  const [rows, setRows] = useState<OwnSession[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [note, setNote] = useState<string | null>(null);

  const load = useCallback(() => {
    setError(null);
    ownSessions()
      .then((r) => setRows([...r].sort((a, b) => Number(b.current) - Number(a.current) || (b.lastSeen ?? b.created).localeCompare(a.lastSeen ?? a.created))))
      .catch((e: unknown) => setError(asApiError(e).status === 404 ? t("这个控制面还不能列出会话。", "This control plane cannot list sessions yet.") : t(`读不到会话：${asApiError(e).message}`, `Sessions cannot be read: ${asApiError(e).message}`)));
  }, [t]);
  useEffect(load, [load]);

  const end = async (s: OwnSession) => {
    setBusy(true);
    setError(null);
    try {
      await endOwnSession(csrf, s.id);
      if (s.current) return location.reload();
      setNote(t("已结束 1 个会话。", "1 session ended."));
      load();
    } catch (e) {
      const err = asApiError(e);
      setError(err.status === 404 ? t("这个会话已经结束了。", "That session has already ended.") : t(`没有结束：${err.message}`, `Not ended: ${err.message}`));
      load();
    } finally {
      setBusy(false);
    }
  };
  const endOthers = async () => {
    setBusy(true);
    setError(null);
    try {
      const n = await endOtherSessions(csrf);
      setNote(n === 0 ? t("没有其他进行中的会话。", "No other session was open.") : t(`已结束其他 ${n} 个会话。`, `${n} other sessions ended.`));
      load();
    } catch (e) {
      setError(t(`没有结束：${asApiError(e).message}`, `Not ended: ${asApiError(e).message}`));
    } finally {
      setBusy(false);
    }
  };

  const columns: ColumnProps<OwnSession>[] = [
    { title: t("设备", "Device"), render: (_, s) => (
      <span title={s.userAgent ?? ""}>{browserOf(s.userAgent) ?? t("未知", "Unknown")}{s.current && <> <Tag size="small" color="arcoblue">{t("当前", "This one")}</Tag></>}</span>
    ) },
    { title: t("来源", "Source"), width: 140, render: (_, s) => <span className="mono">{s.source || "—"}</span> },
    { title: t("登录于", "Signed in"), width: 100, render: (_, s) => <When iso={s.created} /> },
    { title: t("最近活动", "Last seen"), width: 100, render: (_, s) => (s.lastSeen ? <When iso={s.lastSeen} /> : <span className="faint">—</span>) },
    { title: "", width: 90, align: "right", render: (_, s) => (
      <Popconfirm
        title={s.current ? t("结束当前会话？", "End this session?") : t("结束这个会话？", "End this session?")}
        content={s.current ? t("等于退出登录。", "This signs you out.") : t("那台设备要重新登录。", "That device must sign in again.")}
        okButtonProps={{ status: "warning" }}
        onOk={() => void end(s)}
      >
        <Button size="small" type="text" status="warning" disabled={busy}>{s.current ? t("退出", "Sign out") : t("结束", "End")}</Button>
      </Popconfirm>
    ) },
  ];
  const others = rows?.filter((s) => !s.current).length ?? 0;
  return (
    <Modal
      visible
      title={t("我的会话", "My sessions")}
      onCancel={onClose}
      unmountOnExit
      footer={
        <>
          <Button onClick={onClose}>{t("关闭", "Close")}</Button>
          <Popconfirm title={t(`结束其他 ${others} 个会话？`, `End the other ${others} sessions?`)} content={t("除了这个浏览器，其他地方都要重新登录。", "Everywhere but this browser must sign in again.")} okButtonProps={{ status: "warning" }} onOk={() => void endOthers()}>
            <Button type="primary" status="warning" disabled={busy || others === 0}>{t("结束其他全部", "End all others")}</Button>
          </Popconfirm>
        </>
      }
      style={{ width: 720 }}
    >
      <div className="set-form">
        <p className="faint">{t("这个账号现在登录着的地方。看到不认识的就结束它，并修改密码。", "Where this account is signed in now. End any you do not recognise, and change the password.")}</p>
        {note && <Alert type="success" content={note} />}
        {error && <Alert type="error" content={error} />}
        <Table rowKey="id" size="small" loading={rows === null && !error} columns={columns} data={rows ?? []} pagination={false} border={false} />
      </div>
    </Modal>
  );
}
