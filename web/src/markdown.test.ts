import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { isSafeLinkURL, renderMarkdown } from "./markdown";

function mountMarkdown(src: string): HTMLElement {
  const host = document.createElement("div");
  host.appendChild(renderMarkdown(src));
  return host;
}

describe("markdown renderer", () => {
  beforeEach(() => {
    vi.useFakeTimers();
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  it("renders h2, h3, and h4 headings with inline formatting", () => {
    const el = mountMarkdown(
      [
        "# Title with **bold**",
        "## Subtitle with `code`",
        "### Section with *emphasis*",
      ].join("\n")
    );

    const h2 = el.querySelector("h2");
    const h3 = el.querySelector("h3");
    const h4 = el.querySelector("h4");

    expect(h2).not.toBeNull();
    expect(h2?.textContent).toBe("Title with bold");
    expect(h2?.querySelector("strong")?.textContent).toBe("bold");

    expect(h3).not.toBeNull();
    expect(h3?.textContent).toBe("Subtitle with code");
    expect(h3?.querySelector("code.inline-code")?.textContent).toBe("code");

    expect(h4).not.toBeNull();
    expect(h4?.textContent).toBe("Section with emphasis");
    expect(h4?.querySelector("em")?.textContent).toBe("emphasis");
  });

  it("renders bold, italic, and inline code combined on a single line", () => {
    const el = mountMarkdown("Use **strong**, *italic*, and `const x = 1` together.");
    const p = el.querySelector("p");

    expect(p).not.toBeNull();
    expect(p?.querySelector("strong")?.textContent).toBe("strong");
    expect(p?.querySelector("em")?.textContent).toBe("italic");
    expect(p?.querySelector("code.inline-code")?.textContent).toBe("const x = 1");
    expect(p?.textContent).toBe("Use strong, italic, and const x = 1 together.");
  });

  it("renders bullet lists for '-' and '*' and blank-line gaps", () => {
    const el = mountMarkdown(
      [
        "- First **item**",
        "",
        "* Second `item`",
      ].join("\n")
    );

    const items = el.querySelectorAll(".md-li");
    expect(items).toHaveLength(2);
    expect(items[0].querySelector(".md-bullet")?.textContent).toBe("•");
    expect(items[0].querySelector("strong")?.textContent).toBe("item");
    expect(items[1].querySelector(".md-bullet")?.textContent).toBe("•");
    expect(items[1].querySelector("code.inline-code")?.textContent).toBe("item");

    const gaps = el.querySelectorAll(".md-gap");
    expect(gaps).toHaveLength(1);
  });

  it("validates link URL schemes and enforces safe anchor attributes", () => {
    expect(isSafeLinkURL("https://example.com/path")).toBe(true);
    expect(isSafeLinkURL("http://localhost:7420")).toBe(true);
    expect(isSafeLinkURL("mailto:security@example.com")).toBe(true);
    expect(isSafeLinkURL("javascript:alert(1)")).toBe(false);
    expect(isSafeLinkURL("data:text/html,<script>")).toBe(false);
    expect(isSafeLinkURL("vbscript:msgbox(1)")).toBe(false);
    expect(isSafeLinkURL("")).toBe(false);

    const el = mountMarkdown(
      [
        "Safe: [Docs](https://example.com/docs) [Local](http://127.0.0.1:8080) [Mail](mailto:hi@example.com)",
        "Unsafe: [BadJS](javascript:alert(1)) [BadData](data:text/html,hi) [BadVBS](vbscript:msgbox(1))",
      ].join("\n")
    );

    const anchors = Array.from(el.querySelectorAll("a"));
    expect(anchors).toHaveLength(3);
    expect(anchors.map((a) => a.getAttribute("href"))).toEqual([
      "https://example.com/docs",
      "http://127.0.0.1:8080",
      "mailto:hi@example.com",
    ]);
    for (const a of anchors) {
      expect(a.target).toBe("_blank");
      expect(a.rel).toBe("noopener noreferrer");
    }

    const paragraphs = el.querySelectorAll("p");
    expect(paragraphs[1].querySelectorAll("a")).toHaveLength(0);
    expect(paragraphs[1].textContent).toContain("BadJS");
    expect(paragraphs[1].textContent).toContain("BadData");
    expect(paragraphs[1].textContent).toContain("BadVBS");
    expect(paragraphs[1].textContent).not.toContain("javascript:");
    expect(paragraphs[1].textContent).not.toContain("data:");
    expect(paragraphs[1].textContent).not.toContain("vbscript:");
  });

  it("renders fenced code blocks and handles Copy button clipboard + timer state", async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, "clipboard", {
      value: { writeText },
      configurable: true,
    });

    const el = mountMarkdown(
      [
        "```ts",
        "const greeting = 'hello';",
        "console.log(greeting);",
        "```",
        "",
        "```",
        "plain block",
        "```",
      ].join("\n")
    );

    const blocks = el.querySelectorAll(".code-block");
    expect(blocks).toHaveLength(2);

    const firstHead = blocks[0].querySelector(".code-head span");
    const firstCode = blocks[0].querySelector("pre > code");
    const firstBtn = blocks[0].querySelector<HTMLButtonElement>("button.copy-btn");

    expect(firstHead?.textContent).toBe("ts");
    expect(firstCode?.textContent).toBe("const greeting = 'hello';\nconsole.log(greeting);");
    expect(firstBtn?.textContent).toBe("Copy");

    const secondHead = blocks[1].querySelector(".code-head span");
    expect(secondHead?.textContent).toBe("code");

    firstBtn!.click();
    expect(writeText).toHaveBeenCalledTimes(1);
    expect(writeText).toHaveBeenCalledWith("const greeting = 'hello';\nconsole.log(greeting);");
    expect(firstBtn!.textContent).toBe("Copied");

    await vi.advanceTimersByTimeAsync(1399);
    expect(firstBtn!.textContent).toBe("Copied");

    await vi.advanceTimersByTimeAsync(1);
    expect(firstBtn!.textContent).toBe("Copy");
  });

  it("renders inline code nested inside bold, horizontal rules, and blockquotes safely", () => {
    const el = mountMarkdown(
      [
        "Click **`LOAD EARLIER STEPS`** or run **all tests (`-race`)**.",
        "---",
        "> Quoted **note** with `flag`",
      ].join("\n")
    );

    const strongs = Array.from(el.querySelectorAll("p strong"));
    expect(strongs).toHaveLength(2);
    expect(strongs[0].querySelector("code.inline-code")?.textContent).toBe("LOAD EARLIER STEPS");
    expect(strongs[1].querySelector("code.inline-code")?.textContent).toBe("-race");
    expect(el.textContent).not.toContain("`");

    expect(el.querySelector("hr.md-hr")).not.toBeNull();
    const quote = el.querySelector(".md-quote");
    expect(quote).not.toBeNull();
    expect(quote?.querySelector("strong")?.textContent).toBe("note");
    expect(quote?.querySelector("code.inline-code")?.textContent).toBe("flag");
  });
});
