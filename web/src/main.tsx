import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import "@lyco-team/lilyco-ui/styles.css";
import "@lyco-team/lilyco-ui/clarity.css";
import "./index.css";
import { App } from "./App";

const rootEl = document.getElementById("root");
if (rootEl) {
  createRoot(rootEl).render(
    <StrictMode>
      <App />
    </StrictMode>,
  );
}
