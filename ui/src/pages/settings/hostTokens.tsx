import { Alert, Button, Input, InputNumber, Message, Modal, Popconfirm, Radio, Table, type TableColumnProps } from "@arco-design/web-react";
import { useState } from "react";
import type { ApiToken, ApiTokenList, ApiTokenMade } from "../../api/types.ts";
import { Async, Badge, Panel, Tip } from "../../components/ui.tsx";
import { asApiError, isGlobalAdmin, useApp, useLoad } from "../../lib/app.tsx";
import { useLang } from "../../lib/i18n.tsx";
import { apiBase, bearerTryCommand, tokenDaysLeft, tokenExpired, tokenHoursValid, tokenNameProblem, tokenPresets } from "./apiAccess.ts";
import { CopyBtn, When } from "./parts.tsx";
import { actorName } from "./rules.ts";
import { dateOnly, dateTime } from "../../lib/time.ts";

// A host's API tokens. The secret is in the create answer only: it is shown once in a
// modal, kept in component state while that modal is open, and dropped when it closes.
// Never stored, logged or put into a URL.

export function HostTokens() {
  const { t } = useLang();
  const { backend, account, demo } = useApp();
  const admin = isGlobalAdmin(account, demo);
  const state = useLoad<ApiTokenList | null>(() => (admin ? backend.listApiTokens() : Promise.resolve(null)), [backend, admin]);
  const base = apiBase(window.location.origin);

  return (
    <>
      <Panel title={<>{t("API 访问", "API access")}<Tip>{t("脚本与 CI 用 API 令牌调用管理接口，令牌在这里建与吊销。", "Scripts and CI call the management API with an API token, made and revoked here.")}{"\n"}{t("只读令牌：能看只读账号能看的；审计日志、告警设置、账号与令牌看不到。", "Read only: sees what a read-only account sees; never the audit log, alert settings, accounts or tokens.")}{"\n"}{t("读写令牌：另外只能改主机配置文件（站点、路由、名单），照样过放宽确认；不能改账号、令牌、登录安全、上传证书与其他设置。", "Read and write: can also change the host's configuration file (sites, routes, lists), under the same relax checks; never accounts, tokens, sign-in rules, certificate uploads or other settings.")}{"\n"}{t("建它的账号被删、停用或不再是全局管理员时，它建的令牌一并删除；账号恢复或重建同名账号，令牌也不会回来。", "When the account that made it is deleted, disabled or no longer an administrator of all namespaces, its tokens are deleted; enabling the account again, or making one of that name, brings none back.")}{"\n"}{t("写入记进审计日志：操作人 api-token:名字，另记令牌编号与建者。", "Its writes are audited as api-token:<name>, with the token's id and its maker.")}</Tip></>}>
        <dl className="kv set-kv">
          <dt>{t("接口地址", "API address")}</dt><dd className="set-name"><span className="mono">{base}</span><CopyBtn text={base} /></dd>
          <dt>{t("用法", "Use")}</dt><dd className="set-name"><span className="mono">Authorization: Bearer &lt;secret&gt;</span></dd>
        </dl>
      </Panel>
      {admin ? (
        <Async state={state}>{(d) => d === null ? null : <TokenTable list={d} reload={state.reload} />}</Async>
      ) : (
        <Panel title={t("令牌", "Tokens")}><p className="faint set-note">{t("只有管理员账号能查看、新建与吊销令牌。", "Only an administrator account may see, make and revoke tokens.")}</p></Panel>
      )}
    </>
  );
}

function TokenTable({ list, reload }: { list: ApiTokenList; reload: () => void }) {
  const { t } = useLang();
  const { backend } = useApp();
  const [making, setMaking] = useState(false);
  const [made, setMade] = useState<ApiTokenMade | null>(null);
  // The server lists live and expired tokens apart; one that expired since is moved over here.
  const live = list.items.filter((x) => !tokenExpired(x.expires));
  const expired = [...list.items.filter((x) => tokenExpired(x.expires)), ...list.expired];
  const full = live.length >= list.max;

  const columns: TableColumnProps<ApiToken>[] = [
          { title: t("名字", "Name"), render: (_, x: ApiToken) => <span className="set-name"><b>{x.name}</b><span className="mono faint">{x.hint}…</span></span> },
          { title: t("权限", "Access"), width: 90, render: (_, x: ApiToken) => (x.access === "write" ? <Badge tone="warn">{t("读写", "Read/write")}</Badge> : <Badge tone="muted">{t("只读", "Read only")}</Badge>) },
          { title: t("建者", "Made by"), width: 110, render: (_, x: ApiToken) => <span className="mono">{actorName(x.createdBy).name}</span> },
          { title: t("创建", "Created"), width: 110, render: (_, x: ApiToken) => <When iso={x.created} /> },
          { title: t("到期", "Expires"), width: 130, render: (_, x: ApiToken) => (tokenExpired(x.expires) ? <Badge tone="bad">{t("已过期", "Expired")}</Badge> : <Expires iso={x.expires} />) },
          { title: t("最近使用", "Last used"), width: 110, render: (_, x: ApiToken) => (x.lastUsed ? <When iso={x.lastUsed} /> : <span className="faint">—</span>) },
          { title: "", width: 80, render: (_, x: ApiToken) => tokenExpired(x.expires) ? null : (
            <Popconfirm title={t(`吊销 ${x.name}？用它的脚本下一个请求起就被拒绝，不能恢复。`, `Revoke ${x.name}? Scripts using it are refused from their next request; it cannot be undone.`)} onOk={() => void revoke(x)}>
              <Button size="mini" status="danger" type="text">{t("吊销", "Revoke")}</Button>
            </Popconfirm>
          ) },
        ];

  const revoke = async (x: ApiToken) => {
    try {
      await backend.revokeApiToken(x.id);
      Message.success(t(`已吊销 ${x.name}`, `${x.name} is revoked`));
    } catch (e) {
      const err = asApiError(e);
      Message.error(err.status === 404 ? t("这个令牌已经不在了。", "That token is gone already.") : err.message);
    }
    reload();
  };

  return (
    <Panel title={t("令牌", "Tokens")} sub={t(`有效 ${live.length} / ${list.max} 个`, `${live.length} of ${list.max} in effect`)}
      actions={<Button type="primary" size="small" disabled={full} onClick={() => setMaking(true)}>{t("新建令牌", "New token")}</Button>}>
      {full && <Alert type="warning" content={t(`已有 ${list.max} 个未过期的令牌，先吊销一个再建。`, `There are ${list.max} unexpired tokens; revoke one first.`)} />}
      <Table rowKey="id" size="small" pagination={false} data={live} noDataElement={<span className="faint">{t("还没有有效的令牌", "No token in effect")}</span>} columns={columns} />
      {expired.length > 0 && (
        <>
          <p className="faint set-note">{t("最近过期", "Lately expired")}<Tip>{t(`最多 ${list.maxExpired} 个，过期 30 天内；已不能用，只留作记录。`, `At most ${list.maxExpired}, in the last 30 days; no longer usable, listed for the record.`)}</Tip></p>
          <Table rowKey="id" size="small" pagination={false} data={expired} columns={columns} />
        </>
      )}
      {making && <MakeToken list={list} onClose={() => setMaking(false)} onMade={(m) => { setMaking(false); setMade(m); reload(); }} />}
      {made && <ShowSecret made={made} onClose={() => setMade(null)} />}
    </Panel>
  );
}

function MakeToken({ list, onClose, onMade }: { list: ApiTokenList; onClose: () => void; onMade: (m: ApiTokenMade) => void }) {
  const { t } = useLang();
  const { backend } = useApp();
  const [name, setName] = useState("");
  const [access, setAccess] = useState<ApiToken["access"]>("read");
  const [hours, setHours] = useState<number | undefined>(list.defaultHours);
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState<string | null>(null);
  const taken = list.items.filter((x) => !tokenExpired(x.expires)).map((x) => x.name);
  const nameIssue = tokenNameProblem(name, taken);
  const hoursOk = tokenHoursValid(hours, list.minHours, list.maxHours);
  const presets = tokenPresets(list.minHours, list.maxHours);

  const make = async () => {
    if (nameIssue || !hoursOk) return;
    setBusy(true);
    setProblem(null);
    try {
      onMade(await backend.createApiToken({ name, access, expiresHours: hours }));
    } catch (e) {
      const err = asApiError(e);
      setProblem(err.status === 409 ? t(`已有 ${list.max} 个未过期的令牌，先吊销一个再建。`, `There are ${list.max} unexpired tokens; revoke one first.`)
        : err.status === 422 ? (err.problems.length ? err.problems.join("；") : err.message)
        : err.status === 403 ? t("只有管理全部命名空间的管理员账号能新建令牌。", "Only an administrator account of all namespaces may make a token.")
        : err.message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal visible title={t("新建 API 令牌", "New API token")} onCancel={onClose} onOk={() => void make()} confirmLoading={busy}
      okText={t("新建", "Make")} okButtonProps={{ disabled: nameIssue !== null || !hoursOk }} unmountOnExit>
      <div className="set-form">
        <label className="set-f"><span>{t("名字", "Name")}<Tip>{t("写用它的脚本或系统，审计日志里会看到这个名字", "Name the script or system that uses it; the audit log shows it")}</Tip></span>
          <Input value={name} maxLength={63} spellCheck={false} autoComplete="off" placeholder="deploy-bot" status={name && nameIssue ? "error" : undefined} onChange={(v) => setName(v.trim())} />
          {name && nameIssue === "form" && <span className="set-err">{t("小写字母、数字和 . _ -，1–63 个字符，首尾是字母或数字", "Lower-case letters, digits and . _ -, 1 to 63, starting and ending with a letter or digit")}</span>}
          {nameIssue === "taken" && <span className="set-err">{t("已有同名的令牌", "A token has this name already")}</span>}
        </label>
        <div className="set-f"><span>{t("权限", "Access")}<Tip>{t("只读：只读账号能看的都能看，什么都不能改。", "Read only: sees what a read-only account sees, changes nothing.")}{"\n"}{t("读写：另外能改主机配置文件（站点、路由、名单）；账号、令牌、登录安全、证书上传与其他设置都不能改。", "Read and write: also changes the host's configuration file (sites, routes, lists); never accounts, tokens, sign-in rules, certificate uploads or other settings.")}</Tip></span>
          <Radio.Group type="button" value={access} onChange={(v: ApiToken["access"]) => setAccess(v)} options={[{ label: t("只读", "Read only"), value: "read" }, { label: t("读写", "Read and write"), value: "write" }]} />
        </div>
        <div className="set-f"><span>{t("有效期", "Lifetime")}<Tip>{t(`${list.minHours} 到 ${list.maxHours} 小时`, `${list.minHours} to ${list.maxHours} hours`)}</Tip></span>
          <span className="set-name set-wrap">
            <Radio.Group type="button" size="small" value={presets.find((p) => p.hours === hours)?.hours} onChange={(v: number) => setHours(v)} options={presets.map((p) => ({ label: p.key, value: p.hours }))} />
            <InputNumber className="set-api-hours" size="small" min={list.minHours} max={list.maxHours} precision={0} value={hours} suffix={t("小时", "h")} onChange={(v) => setHours(typeof v === "number" ? v : undefined)} />
          </span>
          {!hoursOk && <span className="set-err">{t(`${list.minHours} 到 ${list.maxHours} 小时`, `${list.minHours} to ${list.maxHours} hours`)}</span>}
        </div>
        {problem && <Alert type="error" content={problem} />}
      </div>
    </Modal>
  );
}

function ShowSecret({ made, onClose }: { made: ApiTokenMade; onClose: () => void }) {
  const { t } = useLang();
  const [copied, setCopied] = useState(false);
  return (
    <Modal visible title={t(`令牌 ${made.token.name} 已建好`, `Token ${made.token.name} is made`)} onCancel={onClose} maskClosable={false} unmountOnExit
      footer={<Button type="primary" onClick={onClose}>{copied ? t("已复制，关闭", "Copied, close") : t("关闭", "Close")}</Button>}>
      <div className="set-form">
        <Alert type="warning" content={t("令牌只显示这一次，关掉就再也看不到了。现在复制，放进脚本的密钥存储；丢了就吊销重建。", "The secret is shown this once; it cannot be seen again after this closes. Copy it now into the script's secret store; if it is lost, revoke it and make another.")} />
        <div className="set-cmd" onCopy={() => setCopied(true)}>
          <pre className="mono">{made.secret}</pre>
          <span onClick={() => setCopied(true)}><CopyBtn text={made.secret} what={t("令牌", "the token")} /></span>
        </div>
        <span className="faint set-note">{t("放进 MXWAF_TOKEN 环境变量后试一下：", "Put it in MXWAF_TOKEN and try:")}</span>
        <div className="set-cmd"><pre className="mono">{bearerTryCommand(window.location.origin)}</pre><CopyBtn text={bearerTryCommand(window.location.origin)} what={t("命令", "the command")} /></div>
      </div>
    </Modal>
  );
}

function Expires({ iso }: { iso: string }) {
  const { t } = useLang();
  const left = tokenDaysLeft(iso);
  return (
    <span title={dateTime(iso)}>
      {dateOnly(iso)} <span className="faint">{left < 1 ? t("不到 1 天", "under a day") : t(`${left} 天后`, `in ${left} d`)}</span>
    </span>
  );
}
