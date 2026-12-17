export function isSafeLinkURL(raw: string): boolean {
  try {
    const trimmed = raw.trim();
    if (!trimmed) return false;
    const u = new URL(trimmed, "https://example.invalid");
    return u.protocol === "http:" || u.protocol === "https:" || u.protocol === "mailto:";
  } catch {
    return false;
  }
}

interface Block {
  type: "code" | "text";
  lang: string;
  content: string;
}

function splitBlocks(src: string): Block[] {
  const blocks: Block[] = [];
  const regex = /```([a-zA-Z0-9_-]*)\r?\n([\s\S]*?)```/g;
  let lastIndex = 0;
  let match: RegExpExecArray | null;
  while ((match = regex.exec(src)) !== null) {
    if (match.index > lastIndex) {
      blocks.push({ type: "text", lang: "", content: src.slice(lastIndex, match.index) });
    }
    blocks.push({
      type: "code",
      lang: match[1] || "code",
      content: match[2].replace(/\r?\n$/, ""),
    });
    lastIndex = regex.lastIndex;
  }
  if (lastIndex < src.length) {
    blocks.push({ type: "text", lang: "", content: src.slice(lastIndex) });
  }
  return blocks;
}

function appendInline(parent: HTMLElement, text: string, depth = 0): void {
  const regex = /(`[^`]+`|\*\*[^*]+\*\*|\*[^*\n]+\*|\[[^\]]+\]\([^)]+\))/g;
  let last = 0;
  let m: RegExpExecArray | null;
  while ((m = regex.exec(text)) !== null) {
    if (m.index > last) {
      parent.appendChild(document.createTextNode(text.slice(last, m.index)));
    }
    const tok = m[0];
    if (tok.startsWith("`")) {
      const code = document.createElement("code");
      code.className = "inline-code";
      code.textContent = tok.slice(1, -1);
      parent.appendChild(code);
    } else if (tok.startsWith("**")) {
      const strong = document.createElement("strong");
      if (depth < 4) appendInline(strong, tok.slice(2, -2), depth + 1);
      else strong.textContent = tok.slice(2, -2);
      parent.appendChild(strong);
    } else if (tok.startsWith("*")) {
      const em = document.createElement("em");
      if (depth < 4) appendInline(em, tok.slice(1, -1), depth + 1);
      else em.textContent = tok.slice(1, -1);
      parent.appendChild(em);
    } else if (tok.startsWith("[")) {
      const lm = tok.match(/^\[([^\]]+)\]\(([^)]+)\)$/);
      if (lm && isSafeLinkURL(lm[2])) {
        const a = document.createElement("a");
        a.href = lm[2].trim();
        a.target = "_blank";
        a.rel = "noopener noreferrer";
        a.textContent = lm[1];
        parent.appendChild(a);
      } else {
        parent.appendChild(document.createTextNode(lm ? lm[1] : tok));
      }
    }
    last = regex.lastIndex;
  }
  if (last < text.length) {
    parent.appendChild(document.createTextNode(text.slice(last)));
  }
}

function buildCodeBlock(lang: string, content: string): HTMLElement {
  const wrap = document.createElement("div");
  wrap.className = "code-block";

  const head = document.createElement("div");
  head.className = "code-head";

  const label = document.createElement("span");
  label.textContent = lang || "code";

  const btn = document.createElement("button");
  btn.type = "button";
  btn.className = "copy-btn";
  btn.textContent = "Copy";
  btn.addEventListener("click", () => {
    navigator.clipboard?.writeText(content).catch(() => {});
    btn.textContent = "Copied";
    window.setTimeout(() => {
      btn.textContent = "Copy";
    }, 1400);
  });

  head.append(label, btn);

  const pre = document.createElement("pre");
  const code = document.createElement("code");
  code.textContent = content;
  pre.appendChild(code);

  wrap.append(head, pre);
  return wrap;
}

/**
 * Renders Markdown strictly via safe DOM nodes (`createElement` + `textContent`).
 * Never uses `innerHTML`; structurally immune to XSS.
 */
export function renderMarkdown(src: string): DocumentFragment {
  const frag = document.createDocumentFragment();
  const root = document.createElement("div");
  root.className = "md";

  for (const block of splitBlocks(src)) {
    if (block.type === "code") {
      root.appendChild(buildCodeBlock(block.lang, block.content));
      continue;
    }
    const lines = block.content.split(/\r?\n/);
    for (const line of lines) {
      const trimmed = line.trim();
      if (!trimmed) {
        const sp = document.createElement("div");
        sp.className = "md-gap";
        root.appendChild(sp);
        continue;
      }
      if (trimmed.startsWith("### ")) {
        const h = document.createElement("h4");
        appendInline(h, trimmed.slice(4));
        root.appendChild(h);
      } else if (trimmed.startsWith("## ")) {
        const h = document.createElement("h3");
        appendInline(h, trimmed.slice(3));
        root.appendChild(h);
      } else if (trimmed.startsWith("# ")) {
        const h = document.createElement("h2");
        appendInline(h, trimmed.slice(2));
        root.appendChild(h);
      } else if (/^[-*]{3,}$/.test(trimmed)) {
        const hr = document.createElement("hr");
        hr.className = "md-hr";
        root.appendChild(hr);
      } else if (trimmed.startsWith("> ")) {
        const q = document.createElement("div");
        q.className = "md-quote";
        appendInline(q, trimmed.slice(2));
        root.appendChild(q);
      } else if (trimmed.startsWith("- ") || trimmed.startsWith("* ")) {
        const row = document.createElement("div");
        row.className = "md-li";
        const dot = document.createElement("span");
        dot.className = "md-bullet";
        dot.textContent = "•";
        const body = document.createElement("span");
        appendInline(body, trimmed.slice(2));
        row.append(dot, body);
        root.appendChild(row);
      } else {
        const p = document.createElement("p");
        appendInline(p, line);
        root.appendChild(p);
      }
    }
  }

  frag.appendChild(root);
  return frag;
}
