import { Alert, Button, Message, Modal, Radio, Select } from "@arco-design/web-react";
import { useRef, useState } from "react";
import { ApiError } from "../../api/backend.ts";
import type { AccessLogFormat } from "../../api/types.ts";
import { I } from "../../components/icons.tsx";
import { asApiError, useApp } from "../../lib/app.tsx";
import { useLang } from "../../lib/i18n.tsx";
import { buildQuery, exportName, type AccessLogForm } from "./query.ts";

// Days an export may reach back; the API takes at most 90.
export const EXPORT_DAYS = [1, 7, 30, 90] as const;

// An export of what the search form asks for, over its own range: the server writes the whole
// file first and sends it only if it stayed within the bound, so there is never half a file.
export function ExportButton({ form }: { form: AccessLogForm }) {
  const { backend } = useApp();
  const { t } = useLang();
  const [open, setOpen] = useState(false);
  const [format, setFormat] = useState<AccessLogFormat>("ndjson");
  const [days, setDays] = useState<number>(7);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const running = useRef<AbortController | null>(null);

  const { query, problems } = buildQuery({ ...form, minutes: days * 1440 }, t);
  const { limit: _limit, ...filters } = query;

  const start = async () => {
    const ac = new AbortController();
    running.current = ac;
    setBusy(true);
    setError(null);
    try {
      const file = await backend.exportAccessLog(filters, format, ac.signal);
      if (ac.signal.aborted) return;
      save(file.blob, file.name ?? exportName(format));
      if (file.filesDeleted) Message.warning({ content: t(`导出期间有 ${file.filesDeleted} 个文件被保留期清理，结果不完整。`, `${file.filesDeleted} files were removed by the retention during the export; the result is incomplete.`), duration: 8000 });
      setOpen(false);
    } catch (e) {
      if (ac.signal.aborted) return;
      setError(exportError(asApiError(e), t));
    } finally {
      if (running.current === ac) {
        running.current = null;
        setBusy(false);
      }
    }
  };
  const cancel = () => {
    running.current?.abort();
    running.current = null;
    setBusy(false);
  };
  const close = () => {
    cancel();
    setOpen(false);
    setError(null);
  };

  return (
    <>
      <Button size="small" icon={<I name="download" />} onClick={() => setOpen(true)}>{t("导出", "Export")}</Button>
      <Modal
        title={t("导出访问日志", "Export the access log")}
        visible={open}
        onCancel={close}
        maskClosable={!busy}
        footer={busy
          ? <Button onClick={cancel}>{t("取消导出", "Cancel")}</Button>
          : <><Button onClick={close}>{t("关闭", "Close")}</Button><Button type="primary" disabled={problems.length > 0} onClick={() => void start()}>{t("开始导出", "Export")}</Button></>}
      >
        <div className="alog-export">
          <div className="row"><span className="k">{t("格式", "Format")}</span>
            <Radio.Group type="button" size="small" value={format} disabled={busy} onChange={(v: AccessLogFormat) => setFormat(v)}
              options={[{ value: "ndjson", label: "NDJSON" }, { value: "csv", label: "CSV" }]} />
          </div>
          <div className="row"><span className="k">{t("范围", "Range")}</span>
            <Select size="small" style={{ width: 140 }} value={days} disabled={busy} onChange={(v: number) => setDays(v)}
              options={EXPORT_DAYS.map((d) => ({ value: d, label: t(`近 ${d} 天`, `Last ${d} d`) }))} />
          </div>
          <p className="faint">{t("按页面上的筛选条件导出，gzip 压缩，不含 WAF 结果。超过 1 GiB 不导出，请缩小范围或加条件。", "Exports what the filters above match, gzip-compressed, without WAF results. Past 1 GiB nothing is exported: narrow the range or add a condition.")}</p>
          {problems.length > 0 && <Alert type="error" content={problems.join("；")} />}
          {busy && <Alert type="info" content={t("正在生成，范围大时要等几分钟…", "Writing the file; a wide range can take minutes…")} />}
          {error && <Alert type="error" content={error} />}
        </div>
      </Modal>
    </>
  );
}

function exportError(e: ApiError, t: (zh: string, en: string) => string): string {
  if (e.status === 413) return t("结果超过 1 GiB，没有导出。缩小时间范围或加条件再试。", "The result passes 1 GiB and was not exported. Narrow the range or add a condition.");
  if (e.status === 429 && /too many exports/i.test(e.message)) return t(`导出太频繁，${e.retryAfter ?? 6} 秒后再试。`, `Exporting too often; try again in ${e.retryAfter ?? 6} s.`);
  if (e.status === 429) return t(`已有一个导出在进行，${e.retryAfter ?? 5} 秒后再试。`, `Another export is running; try again in ${e.retryAfter ?? 5} s.`);
  if (e.status === 400) return t(`导出条件不对：${e.problems.length ? e.problems.join("；") : e.message}`, `The export was refused: ${e.problems.length ? e.problems.join("; ") : e.message}`);
  if (e.status === 503 && /free disk space/i.test(e.message)) return t("磁盘剩余空间不够写导出文件，没有导出。缩小范围或加条件再试。", "Too little free disk for the export file; nothing was exported. Narrow the range or add a condition.");
  if (e.status === 503) return t("生成超时或访问日志暂时读不了，没有导出。缩小时间范围或加条件，稍后再试。", "Writing timed out or the access log cannot be read now; nothing was exported. Narrow the range or add a condition, and try again later.");
  if (e.status === 403) return t("只有管理员能导出访问日志。", "Only administrators may export the access log.");
  return t(`导出失败：${e.message}`, `The export failed: ${e.message}`);
}

function save(blob: Blob, name: string) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  a.click();
  // The click starts the download before the URL goes.
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
}
