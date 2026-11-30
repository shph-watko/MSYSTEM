import { APP_HTML } from "../src/ui.js";

const start = APP_HTML.lastIndexOf("<script>");
const end = APP_HTML.lastIndexOf("</script>");

if (start < 0 || end < start) {
  throw new Error("Inline application script was not found in APP_HTML.");
}

const browserScript = APP_HTML.slice(start + "<script>".length, end);
if (!browserScript.trim()) {
  throw new Error("Inline application script is empty.");
}

// Compile only. Browser globals are intentionally not executed in Node.
new Function(browserScript);
console.log("MSYSTEM inline browser script syntax: OK");
