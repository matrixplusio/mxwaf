import { Alert, Button, Checkbox, Input, InputTag, Message, Radio } from "@arco-design/web-react";
import { useState } from "react";
import type { AccessLogRelaxation, AccessLogSettings, AccessLogSettingsView } from "../../api/types.ts";
import { Async, Panel, Tip } from "../../components/ui.tsx";
import { asApiError, isGlobalAdmin, useApp, useLoad } from "../../lib/app.tsx";
import { useLang } from "../../lib/i18n.tsx";
import { isSensitive, normalized, PROBLEM_RELAXES, relaxationsOf, relaxText, sameSettings, settingsProblems } from "./accessLogKeep.ts";
import { MAX_REASON, reasonProblem } from "./defaults.ts";

// What the access log keeps of each request: which headers, and the query string. Keeping more
// is confirmed with a reason, which goes into the audit log.
export function AccessLogKeep() {
  const { backend } = useApp();
  const state = useLoad(() => backend.getAccessLogSettings(), [backend]);
  return (
    <Async state={state}>
      {(v) => <Edit key={v.resourceVersion} view={v} onSaved={state.reload} />}
    </Async>
  );
}

function Edit({ view, onSaved }: { view: AccessLogSettingsView; onSaved: () => void }) {
  const { t } = useLang();
  const { backend, account, demo } = useApp();
  const canWrite = isGlobalAdmin(account, demo);
  const [s, setS] = useState<AccessLogSettings>(view.settings);
  const [relax, setRelax] = useState<AccessLogRelaxation[] | null>(null);
  const [confirm, setConfirm] = useState(false);
  const [reason, setReason] = useState("");
  const [serverProblems, setServerProblems] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const dirty = !sameSettings(s, view.settings);
  const problems = settingsProblems(s, view.limits, t);
  const reasonIssue = relax ? reasonProblem(reason, t) : null;
  const change = (next: AccessLogSettings) => {
    setS(next);
    setRelax(null);
    setConfirm(false);
    setServerProblems([]);
  };

  const save = async () => {
    setBusy(true);
    try {
      await backend.putAccessLogSettings({ settings: normalized(s), resourceVersion: view.resourceVersion, ...(relax ? { confirmRelax: true, reason: reason.trim() } : {}) });
      Message.success(t("已保存，新请求按新设置记录", "Saved; new requests are kept as it says"));
      onSaved();
    } catch (e) {
      const err = asApiError(e);
      if (err.type === PROBLEM_RELAXES) {
        setRelax(relaxationsOf(err.relaxations));
        setConfirm(false);
      } else if (err.status === 409) {
        Message.warning(t("记录设置在你读取之后被改过，已重新读取。", "The settings changed since they were read; they are read again."));
        onSaved();
      } else if (err.status === 422 || err.status === 400) setServerProblems(err.problems.length ? err.problems : [err.message]);
      else if (err.status === 403) Message.error(t("只有管理全部命名空间的管理员账号能修改。", "Only an administrator account of all namespaces may change it."));
      else Message.error(err.message);
    } finally {
      setBusy(false);
    }
  };

  const sensitive = s.headers.filter((h) => isSensitive(h, view.defaults));
  return (
    <Panel title={t("记录内容", "What is kept")} sub={t("访问日志每条记下哪些请求头、怎样记查询串。只影响之后的请求；记得更多要填原因，记进审计日志。", "Which headers each access log entry keeps, and how its query string is kept. Later requests only; keeping more needs a reason, which is audited.")}>
      <div className="set-form set-hd">
        {view.problem === "unreadable" && <Alert type="warning" content={t("本机保存的记录设置读不出：现在不记请求头，也不记查询串。保存一次会改回可用的内容。", "This host's stored settings cannot be read: no header and no query string is kept now. Saving once makes them usable again.")} />}
        {!canWrite && <p className="faint set-note">{t("只读：只有管理全部命名空间的管理员账号能修改。", "Read only: only an administrator account of all namespaces may change it.")}</p>}
        <div className="set-f"><span>{t("查询串", "Query string")}<Tip>{t("打码：下面列出的参数值换成 ***。完整：原样记录，可能带令牌、手机号等。不记：只记路径。", "Masked: the values of the parameters below become ***. Whole: as sent, which may hold tokens or phone numbers. Not kept: the path only.")}</Tip></span>
          <Radio.Group type="button" size="small" disabled={!canWrite} value={s.query} onChange={(q: AccessLogSettings["query"]) => change({ ...s, query: q })}
            options={[{ value: "redact", label: t("打码", "Masked") }, { value: "full", label: t("完整", "Whole") }, { value: "off", label: t("不记", "Not kept") }]} />
        </div>
        {s.query === "redact" && (
          <div className="set-f"><span>{t("打码的参数", "Masked parameters")}<Tip>{t(`参数名不分大小写，最多 ${view.limits.maxRedactNames} 个。默认：${view.defaults.redact.join("、")}。`, `Names in any case, at most ${view.limits.maxRedactNames}. Defaults: ${view.defaults.redact.join(", ")}.`)}</Tip></span>
            <InputTag size="small" allowClear saveOnBlur disabled={!canWrite} value={s.redact} placeholder={t("输入参数名后回车", "Type a name and press Enter")} onChange={(v: string[]) => change({ ...s, redact: v })} />
          </div>
        )}
        <div className="set-f"><span>{t("记录的请求头", "Headers kept")}<Tip>{t(`最多 ${view.limits.maxHeaders} 个；host、user-agent、referer 总会记录。敏感头（${view.defaults.sensitiveHeaders.join("、")}，以及名字含 ${view.defaults.sensitiveHeaderParts.join("、")} 的）只记有没有和长度，不记内容。`, `At most ${view.limits.maxHeaders}; host, user-agent and referer are always kept. A sensitive header (${view.defaults.sensitiveHeaders.join(", ")}, or a name holding ${view.defaults.sensitiveHeaderParts.join(", ")}) is kept only as there and its length.`)}</Tip></span>
          <InputTag size="small" allowClear saveOnBlur disabled={!canWrite} value={s.headers} placeholder={t("输入头名后回车，如 x-tenant", "Type a name and press Enter, like x-tenant")} onChange={(v: string[]) => change({ ...s, headers: v })} />
        </div>
        {sensitive.length > 0 && <span className="faint">{t(`只记长度：${sensitive.join("、")}`, `Length only: ${sensitive.join(", ")}`)}</span>}
        {(problems.length > 0 || serverProblems.length > 0) && <Alert type="error" content={<ul className="set-list">{[...problems, ...serverProblems].map((p) => <li key={p}>{p}</li>)}</ul>} />}
        {relax && (
          <>
            <Alert type="warning" title={t("这次修改会记得更多", "This change keeps more")}
              content={<ul className="set-list">{relax.map((r) => <li key={r.field}>{relaxText(r, t)}</li>)}</ul>} />
            <Checkbox checked={confirm} onChange={setConfirm}>{t("我确认访问日志会多记上面这些内容；原因写在下面并记进审计日志", "I accept the access log keeps what is listed above; the reason below goes into the audit log")}</Checkbox>
            <Input.TextArea className="ta-grow" value={reason} onChange={setReason} maxLength={MAX_REASON} placeholder={t("原因", "Reason")} />
            {reasonIssue && confirm && <span className="faint">{reasonIssue}</span>}
          </>
        )}
        {canWrite && (
          <div className="set-hd-row">
            <Button type="primary" size="small" loading={busy} disabled={!dirty || problems.length > 0 || (relax !== null && (!confirm || reasonIssue !== null))} onClick={() => void save()}>
              {relax ? t("确认并保存", "Confirm and save") : t("保存", "Save")}
            </Button>
            {dirty && <Button size="small" type="text" onClick={() => change(view.settings)}>{t("撤销修改", "Discard changes")}</Button>}
          </div>
        )}
      </div>
    </Panel>
  );
}
