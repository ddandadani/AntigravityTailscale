import "./styles.css";
import { PocketApp } from "./ui";

if ("serviceWorker" in navigator) {
  window.addEventListener("load", () => {
    navigator.serviceWorker.register("/sw.js").catch(() => {});
  });
}

const root = document.getElementById("app");
if (root) {
  const app = new PocketApp(root);
  app.start();
}
