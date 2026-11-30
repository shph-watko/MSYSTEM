import { APP_HTML } from "../src/ui.js";

const scripts = [...APP_HTML.matchAll(/<script(?:\\s[^>]*)?>([\\s\\S]*?)<\\/script>/g)]
  .map((match) => match[1])
  .filter((script) => script.trim().length > 0);

if (scripts.length === 0) {
  throw new Error("No inline application script was found in APP_HTML.");
}

// Compile only. Browser globals are intentionally not executed in Node.
new Function(scripts[scripts.length - 1]);
console.log("MSYSTEM inline browser script syntax: OK");
