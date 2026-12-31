import React from "react";
import ReactDOM from "react-dom/client";
import App from "./App";
import "./styles/themeTokens.css";

window.addEventListener("error", (ev: ErrorEvent): void => {
  const root = document.getElementById("root");
  if (root && !root.hasChildNodes()) {
    root.textContent = ev.message || "Unexpected application error.";
  }
});

ReactDOM.createRoot(document.getElementById("root") as HTMLElement).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>,
);
