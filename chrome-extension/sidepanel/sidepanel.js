// Side Panel entrypoint for eNotesMgr Companion (MV3 ES module).

import { initCompanionUI } from "../lib/companion-ui.js";

document.addEventListener("DOMContentLoaded", () => {
  initCompanionUI({ surface: "sidepanel" });
});
