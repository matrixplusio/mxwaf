import { Button, Modal } from "@arco-design/web-react";
import { useState } from "react";
import { useLang } from "../../lib/i18n.tsx";

// An error page shown as the browser would get it, in a sandbox with no scripts, no forms and a
// unique origin: its markup is never put into the console's own page. Non-HTML is shown as text.
export function PagePreview({ status, contentType, body }: { status: number; contentType: string; body: string }) {
  const { t } = useLang();
  const [open, setOpen] = useState(false);
  return (
    <>
      <Button size="mini" type="text" disabled={body === ""} onClick={() => setOpen(true)}>{t("预览", "Preview")}</Button>
      {open && (
        <Modal visible unmountOnExit footer={null} onCancel={() => setOpen(false)} style={{ width: "min(960px, calc(100vw - 32px))" }}
          title={<span className="mono">{status} · {contentType}</span>}>
          {contentType === "text/html"
            ? <iframe className="set-ep-frame" title={`${status}`} sandbox="" referrerPolicy="no-referrer" srcDoc={body} />
            : <pre className="set-ep-text mono">{body}</pre>}
        </Modal>
      )}
    </>
  );
}
