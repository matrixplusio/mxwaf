import { Modal } from "@arco-design/web-react";
import type { TargetRef } from "../../api/types.ts";
import { useLang } from "../../lib/i18n.tsx";
import type { Weakening } from "../../lib/policy.ts";

export function targetText(ref: TargetRef, t: (zh: string, en: string) => string): string {
  if (ref.kind === "Namespace") return t("整个命名空间", "Whole namespace");
  return `${ref.kind === "Gateway" ? t("网关", "Gateway") : t("路由", "Route")} ${ref.name}`;
}

// Saving a change that lets more through needs a second, explicit step; the
// list is a client-side hint, the server's audit marks are the record.
export function WeakenModal({ items, busy, onOk, onCancel }: { items: Weakening[] | null; busy: boolean; onOk: () => void; onCancel: () => void }) {
  const { t } = useLang();
  const certain = (items ?? []).some((w) => w.kind === "certain");
  return (
    <Modal
      visible={items !== null}
      title={certain ? t("这次修改会放宽防护", "This change weakens protection") : t("可能削弱上层更严的设置", "May weaken a stricter layer above")}
      okText={t("我知道，继续保存", "I understand; save anyway")}
      cancelText={t("取消", "Cancel")}
      okButtonProps={{ status: "danger" }}
      confirmLoading={busy}
      onOk={onOk}
      onCancel={onCancel}
      unmountOnExit
    >
      <ul className="weaken-list">
        {(items ?? []).map((w) => (
          <li key={w.field} className="mono">
            {w.field}: {w.from} {w.from && w.to ? "→" : ""} {w.to}
          </li>
        ))}
      </ul>
      <p className="faint">{t("保存后会记入审计，并标记为放宽。", "The save is audited and marked as relaxing.")}</p>
    </Modal>
  );
}
