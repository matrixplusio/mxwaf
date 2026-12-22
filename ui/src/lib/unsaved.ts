// Edits a page holds that are not yet written. The page sets it while it has them; leaving
// the page (another menu entry, a link, back, reload, closing the tab) then asks first,
// because the edits go with the page.

let unsaved = false;

export function setUnsaved(on: boolean): void {
  unsaved = on;
}

export function hasUnsaved(): boolean {
  return unsaved;
}

// A reload or a closed tab: the browser asks with its own words.
if (typeof addEventListener === "function") {
  addEventListener("beforeunload", (e) => {
    if (!unsaved) return;
    e.preventDefault();
    e.returnValue = "";
  });
}
