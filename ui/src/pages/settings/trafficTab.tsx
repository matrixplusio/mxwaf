import { Alert, Button, Message, Modal, Switch } from "@arco-design/web-react";
import { useRef, useState } from "react";
import type { GeoIPView } from "../../api/types.ts";
import { Async, Badge, Panel, Tip } from "../../components/ui.tsx";
import { asApiError, isGlobalAdmin, useApp, useLoad } from "../../lib/app.tsx";
import { useLang } from "../../lib/i18n.tsx";
import { dateOnly, dateTime } from "../../lib/time.ts";
import { actorName } from "./rules.ts";

// A host's traffic statistics: the switch the gateways read, and the region database the event
// store places addresses with. Both are the control plane's own files; writes are a global
// administrator account's and go to the audit log.

// The upload's limit (64 MiB sent); larger is refused before it is sent.
const MAX_UPLOAD = 64 << 20;

function mib(n: number): string {
  return `${(n / (1 << 20)).toFixed(1)} MiB`;
}

export function TrafficSettings() {
  return (
    <>
      <TrafficSwitch />
      <RegionDatabase />
    </>
  );
}

function TrafficSwitch() {
  const { t } = useLang();
  const { backend, account, demo, refreshInfo } = useApp();
  const state = useLoad(() => backend.getTrafficSwitch(), [backend]);
  const [busy, setBusy] = useState(false);
  const canWrite = isGlobalAdmin(account, demo);
  const flip = async (enabled: boolean) => {
    const v = state.data;
    if (!v) return;
    setBusy(true);
    try {
      await backend.putTrafficSwitch(enabled, v.resourceVersion);
      Message.success(enabled ? t("已打开，网关几秒内开始上报", "On; gateways start reporting within seconds") : t("已关闭；已有的汇总保留到保留期满", "Off; the summaries kept stay until their retention"));
      state.reload();
      refreshInfo?.();
    } catch (e) {
      const err = asApiError(e);
      if (err.status === 409) {
        Message.error(t("开关刚被别处改过，已重新读取", "The switch changed elsewhere; read again"));
        state.reload();
      } else Message.error(err.message);
    } finally {
      setBusy(false);
    }
  };
  return (
    <Panel title={<>{t("流量统计", "Traffic statistics")}<Tip>{t("打开后网关每分钟上报请求数、访客、状态码与来源地区的汇总，大屏和流量页用它；普通请求不入库。默认关。切换时网关会重新加载配置并排空现有连接。", "When on, gateways report a summary a minute (requests, visitors, status codes, source regions) for the dashboard and traffic pages; ordinary requests are not stored. Off by default. Switching reloads the gateways and drains open connections.")}</Tip></>}>
      <Async state={state}>
        {(v) => (
          <div className="set-form">
            {v.problem === "unreadable" && <Alert type="warning" content={t("开关文件读不了，统计按关闭处理；在这里保存一次会改回可用的内容。", "The switch file cannot be read; statistics are off. Saving here once makes it usable again.")} />}
            {v.problem === "no-key" && <Alert type="warning" content={t("开关已开，但读不到访客哈希钥匙，统计没有生效；在主机上检查钥匙文件。", "On, but the visitor hash key cannot be read, so nothing is counted; check the key file on the host.")} />}
            {v.problem === "no-event-log" && <Alert type="warning" content={t("开关已开，但网关没有写事件，统计没有生效；在主机上检查事件转发。", "On, but the gateways write no events, so nothing is counted; check event shipping on the host.")} />}
            <label className="set-check">
              <Switch size="small" checked={v.enabled} loading={busy} disabled={!canWrite} onChange={(on) => void flip(on)} />
              {v.enabled ? <Badge tone="good">{t("已开启", "On")}</Badge> : <Badge tone="muted">{t("已关闭", "Off")}</Badge>}
            </label>
            {!canWrite && <p className="faint set-note">{t("只读：只有管理员账号能修改。", "Read only: only an administrator account may change it.")}</p>}
          </div>
        )}
      </Async>
    </Panel>
  );
}

function sourceText(s: GeoIPView["source"], t: (zh: string, en: string) => string): string {
  return s === "bundled" ? t("安装包自带", "Shipped with the package") : s === "download" ? t("从 DB-IP 下载", "Downloaded from DB-IP") : s === "upload" ? t("上传", "Uploaded") : t("没有", "None");
}

function RegionDatabase() {
  const { t } = useLang();
  const { backend, account, demo, refreshInfo } = useApp();
  const state = useLoad(() => backend.getGeoIP(), [backend]);
  const [busy, setBusy] = useState<"download" | "upload" | null>(null);
  const [stale, setStale] = useState(false);
  const file = useRef<HTMLInputElement>(null);
  const canWrite = isGlobalAdmin(account, demo);

  const failed = (e: unknown) => {
    const err = asApiError(e);
    if (err.status === 409) Message.error(t("另一次下载或上传还在进行，稍后再试", "Another download or upload is under way; try again shortly"));
    else Message.error(t(`没有替换，原来的库照常使用：${err.message}`, `Nothing replaced; the database in place stays: ${err.message}`));
    state.reload();
  };

  const download = async (force: boolean) => {
    setBusy("download");
    try {
      const v = await backend.downloadGeoIP(force);
      if (v.unchanged) {
        setStale(true);
        Message.info(t("DB-IP 上没有更新的版本，没有替换", "DB-IP has nothing newer; nothing replaced"));
      } else {
        setStale(false);
        Message.success(t("已替换，事件存储会自动重新读取", "Replaced; the event store reads it again by itself"));
        refreshInfo?.();
      }
      state.reload();
    } catch (e) {
      failed(e);
    } finally {
      setBusy(null);
    }
  };

  const upload = (f: File) => {
    if (f.size > MAX_UPLOAD) {
      Message.error(t(`文件 ${mib(f.size)}，超过 64 MiB`, `The file is ${mib(f.size)}, over 64 MiB`));
      return;
    }
    Modal.confirm({
      title: t("用这个文件替换地区库？", "Replace the region database with this file?"),
      content: t(`${f.name}（${mib(f.size)}）。校验通过才替换；不通过时原来的库照常使用。`, `${f.name} (${mib(f.size)}). It replaces the one in place only if it checks out; otherwise the one in place stays.`),
      okText: t("上传", "Upload"),
      cancelText: t("取消", "Cancel"),
      onOk: async () => {
        setBusy("upload");
        try {
          await backend.uploadGeoIP(f, f.name);
          setStale(false);
          Message.success(t("已替换，事件存储会自动重新读取", "Replaced; the event store reads it again by itself"));
          state.reload();
          refreshInfo?.();
        } catch (e) {
          failed(e);
        } finally {
          setBusy(null);
        }
      },
    });
  };

  return (
    <Panel
      title={<>{t("地区库", "Region database")}<Tip>{t("事件存储用它把来源地址换成国家或地区，大屏地图与流量页的地区都靠它；内网地址显示「内网」。可从 DB-IP 下载最新的免费国家库，网络不通时可上传自己的 .mmdb 或 .mmdb.gz（MaxMind 或 DB-IP 格式，≤64 MiB）。", "The event store places source addresses in a country or region with it, for the dashboard map and the traffic pages; private addresses show as private. Fetch DB-IP's latest free country database, or upload your own .mmdb or .mmdb.gz (MaxMind or DB-IP layout, at most 64 MiB) where DB-IP cannot be reached.")}</Tip></>}
      actions={canWrite && (
        <>
          <Button size="small" type="primary" loading={busy === "download"} disabled={busy !== null} onClick={() => void download(false)}>{t("下载最新", "Download latest")}</Button>
          <Button size="small" loading={busy === "upload"} disabled={busy !== null} onClick={() => file.current?.click()}>{t("上传", "Upload")}</Button>
          <input ref={file} type="file" accept=".mmdb,.gz,application/octet-stream,application/gzip" hidden onChange={(e) => {
            const f = e.target.files?.[0];
            e.target.value = "";
            if (f) upload(f);
          }} />
        </>
      )}
    >
      <Async state={state}>
        {(v) => (
          <div className="set-form">
            {!v.available && <Alert type="warning" content={t("没有可用的地区库，来源地区显示为空。下载或上传一个即可。", "No usable region database: source regions show as unknown. Download or upload one.")} />}
            {v.available && v.loaded === false && <Alert type="info" content={t("事件存储还没读到这份库，通常几十秒内会读上。", "The event store has not loaded it yet; it usually does within a minute.")} />}
            {stale && canWrite && (
              <Alert type="info" content={<>{t("已是 DB-IP 上最新的版本。", "This is DB-IP's latest already.")} <Button size="mini" type="text" disabled={busy !== null} onClick={() => void download(true)}>{t("仍要重新下载", "Download again anyway")}</Button></>} />
            )}
            {v.lastAttempt && !v.lastAttempt.ok && (
              <Alert type="error" content={t(`${dateTime(v.lastAttempt.time)} ${v.lastAttempt.kind === "download" ? "下载" : "上传"}失败：${v.lastAttempt.error ?? "原因未知"}；原来的库照常使用。`, `${v.lastAttempt.kind === "download" ? "Download" : "Upload"} at ${dateTime(v.lastAttempt.time)} failed: ${v.lastAttempt.error ?? "no reason given"}; the one in place stays.`)} />
            )}
            {v.available && (
              <dl className="kv set-kv">
                <dt>{t("来源", "Source")}</dt><dd>{sourceText(v.source, t)}{v.fileName && <span className="mono dim"> · {v.fileName}</span>}</dd>
                <dt>{t("类型", "Type")}</dt><dd className="mono">{v.databaseType ?? "—"}</dd>
                <dt>{t("数据日期", "Built")}</dt><dd>{v.buildTime ? dateOnly(v.buildTime) : "—"}</dd>
                <dt>{t("大小", "Size")}</dt><dd>{v.size !== undefined ? mib(v.size) : "—"}</dd>
                <dt>{t("更新", "Updated")}</dt><dd>{v.updatedAt ? dateTime(v.updatedAt) : "—"}{v.updatedBy && <span className="dim"> · {actorName(v.updatedBy).name}</span>}</dd>
                {v.sha256 && <><dt>SHA-256</dt><dd className="mono dim" title={v.sha256}>{v.sha256.slice(0, 16)}…</dd></>}
                {v.attribution && <><dt>{t("署名", "Credit")}</dt><dd><Attribution geo={v} /></dd></>}
              </dl>
            )}
            {!canWrite && <p className="faint set-note">{t("只读：只有管理员账号能下载或上传。", "Read only: only an administrator account may download or upload.")}</p>}
          </div>
        )}
      </Async>
    </Panel>
  );
}

// The credit the database's licence asks for (CC BY 4.0 for DB-IP Lite), linked.
export function Attribution({ geo, className }: { geo: Pick<GeoIPView, "attribution" | "attributionURL">; className?: string }) {
  if (!geo.attribution) return null;
  const url = geo.attributionURL && /^https:\/\//.test(geo.attributionURL) ? geo.attributionURL : undefined;
  return url ? <a className={className} href={url} target="_blank" rel="noopener noreferrer">{geo.attribution}</a> : <span className={className}>{geo.attribution}</span>;
}
