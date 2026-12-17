import {
  APIError,
  cancelConversation,
  connectEventStream,
  continueInACP,
  createConversation,
  exchangePairingCode,
  extractPairFragment,
  fetchApprovals,
  fetchArtifactText,
  fetchConversationDetail,
  fetchConversations,
  fetchFullStep,
  fetchHostInfo,
  fetchProjects,
  fetchSession,
  fetchSkills,
  logoutSession,
  resolveApproval,
  sendMessage,
  sendTestPush,
  subscribeWebPush,
  updateConversation,
  updateMobileSettings,
} from "./api";
import { renderMarkdown } from "./markdown";
import {
  filterSkills,
  findSlashSkillQuery,
  formatModelBadge,
  groupConversationsByProject,
  MODE_OPTIONS,
  MODEL_OPTIONS,
  parseModelSpec,
  STARTER_PROMPTS,
  THINKING_OPTIONS,
} from "./state";
import type {
  ApprovalRequest,
  Artifact,
  Conversation,
  ExecutionMode,
  HostInfo,
  MessageStep,
  Project,
  SkillSummary,
  StreamDelta,
  StreamEvent,
  ThinkingLevel,
} from "./types";

type FilterMode = "all" | "running" | "app" | "acp" | "pinned";
type AuthState = "checking" | "unauthenticated" | "pending_confirm" | "authenticated";

function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  className?: string,
  text?: string
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function mkBtn(className: string, text: string, onClick: () => void): HTMLButtonElement {
  const b = el("button", className, text);
  b.type = "button";
  b.addEventListener("click", onClick);
  return b;
}

function sheetHead(title: string, closeLabel: string, dlg: HTMLDialogElement): HTMLElement {
  const head = el("div", "sheet-head");
  head.append(el("span", "", title), mkBtn("btn sm", closeLabel, () => dlg.close()));
  return head;
}

function renderSkillRow(sk: SkillSummary, active: boolean, onClick: () => void): HTMLButtonElement {
  const item = mkBtn(active ? "skill-item active" : "skill-item", "", onClick);
  const left = el("div");
  left.style.minWidth = "0";
  left.append(
    el("div", "skill-name", `/${sk.name}`),
    el("div", "skill-desc", sk.description || "(no description)")
  );
  item.append(left, el("span", "tag", sk.scope.toUpperCase()));
  return item;
}

function clear(node: HTMLElement): void {
  while (node.firstChild) node.removeChild(node.firstChild);
}

function formatCharCount(n: number): string {
  return n >= 1000 ? `${(n / 1000).toFixed(1)}k chars` : `${n} chars`;
}

function summarizeLine(text: string, maxLen = 40): string {
  const first = (text || "")
    .split(/\r?\n/)
    .find((line) => line.trim().length > 0)
    ?.trim();
  if (!first) return "empty";
  return first.length > maxLen ? `${first.slice(0, maxLen - 1)}…` : first;
}

/**
 * Zero-framework, monochrome terminal DOM View/Controller for Antigravity Pocket.
 * - Uses pure DOM APIs (`createElement` + `textContent`) with ZERO `innerHTML` (XSS-immune).
 * - Uses `requestAnimationFrame` token coalescing so streaming touches 1 node at most once/frame.
 * - Theme tokens live in `src/theme.css` so anyone can restyle the UI in one file.
 */
export class PocketApp {
  private root: HTMLElement;
  private authState: AuthState = "checking";
  private pairCode = "";
  private pendingSAS = "";
  private pairError = "";

  private wsConnected = false;
  private disconnectWS: (() => void) | null = null;
  private pendingPollTimer: number | null = null;
  private toastTimer: number | null = null;

  private host: HostInfo | null = null;
  private projects: Project[] = [];
  private skills: SkillSummary[] = [];
  private conversations: Conversation[] = [];
  private collapsedProjects = new Set<string>();

  private filter: FilterMode = "all";
  private search = "";
  private selectedId: string | null = null;
  private activeConv: Conversation | null = null;
  private steps: MessageStep[] = [];
  private hasMoreSteps = false;
  private loadingEarlier = false;
  private showTrace = true;
  private openDetailsKeys = new Set<string>();
  private artifacts: Artifact[] = [];
  private approvals: ApprovalRequest[] = [];

  // Session creation & prompt config state
  private newEngine: "acp" | "app" = "app";
  private newProjectId = "";
  private newCwd = "";
  private selectedModel = "gemini-4-neon";
  private selectedThinking: ThinkingLevel = "high";
  private selectedMode: ExecutionMode = "review";
  private themeOverride: "" | "dark" | "light" = "";

  private drawerOpen = false;
  private sending = false;

  // rAF-coalesced streaming state
  private streamText = "";
  private streamThinking = "";
  private streamThinkingOpen = false;
  private streamRAF: number | null = null;

  // Cached DOM references inside the authenticated shell
  private shellEl: HTMLElement | null = null;
  private convListEl: HTMLElement | null = null;
  private drawerFootStatusEl: HTMLElement | null = null;
  private statusDotEl: HTMLElement | null = null;
  private titleEl: HTMLElement | null = null;
  private themeBtnEl: HTMLButtonElement | null = null;
  private artifactsBtnEl: HTMLButtonElement | null = null;
  private approvalStripEl: HTMLButtonElement | null = null;
  private toastEl: HTMLElement | null = null;
  private feedEl: HTMLElement | null = null;
  private feedInnerEl: HTMLElement | null = null;
  private streamLiveEl: HTMLElement | null = null;
  private composerInputEl: HTMLTextAreaElement | null = null;
  private composerMetaEl: HTMLElement | null = null;
  private skillPopupEl: HTMLElement | null = null;
  private sendBtnEl: HTMLButtonElement | null = null;

  private slashMatches: SkillSummary[] = [];
  private slashIndex = 0;
  private slashStart = -1;

  private configDialogEl: HTMLDialogElement | null = null;
  private approvalDialogEl: HTMLDialogElement | null = null;
  private artifactsDialogEl: HTMLDialogElement | null = null;
  private settingsDialogEl: HTMLDialogElement | null = null;

  constructor(root: HTMLElement) {
    this.root = root;
    this.pairCode = extractPairFragment();
    this.selectedId = new URLSearchParams(window.location.search).get("c");
  }

  async start(): Promise<void> {
    this.renderAuthScreen();
    try {
      await fetchSession();
      this.enterAuthenticated();
    } catch (err) {
      if (err instanceof APIError && err.code === "pending_confirmation") {
        this.authState = "pending_confirm";
        this.renderAuthScreen();
        this.startPendingPoll();
      } else {
        this.authState = "unauthenticated";
        this.renderAuthScreen();
      }
    }
  }

  destroy(): void {
    this.disconnectWS?.();
    this.disconnectWS = null;
    if (this.pendingPollTimer !== null) {
      window.clearInterval(this.pendingPollTimer);
      this.pendingPollTimer = null;
    }
    if (this.streamRAF !== null) {
      window.cancelAnimationFrame(this.streamRAF);
      this.streamRAF = null;
    }
    if (this.toastTimer !== null) {
      window.clearTimeout(this.toastTimer);
      this.toastTimer = null;
    }
  }

  private showToast(msg: string): void {
    if (!this.toastEl) return;
    this.toastEl.textContent = msg;
    this.toastEl.classList.remove("hidden");
    if (this.toastTimer !== null) window.clearTimeout(this.toastTimer);
    this.toastTimer = window.setTimeout(() => {
      this.toastEl?.classList.add("hidden");
    }, 3000);
  }

  private toggleTheme(): void {
    const prefersLight =
      typeof window.matchMedia === "function" &&
      window.matchMedia("(prefers-color-scheme: light)").matches;
    const currentIsLight =
      this.themeOverride === "light" || (this.themeOverride === "" && prefersLight);
    this.themeOverride = currentIsLight ? "dark" : "light";
    document.documentElement.setAttribute("data-theme", this.themeOverride);
    if (this.themeBtnEl) {
      this.themeBtnEl.textContent = this.themeOverride === "light" ? "DARK" : "LIGHT";
    }
  }

  // ---------- Auth & Two-Phase Pairing Views ----------

  private renderAuthScreen(): void {
    clear(this.root);
    const wrap = el("main", "auth-wrap");

    if (this.authState === "checking") {
      const card = el("section", "auth-card");
      card.appendChild(el("p", "mono muted", "CONNECTING OVER TAILSCALE..."));
      wrap.appendChild(card);
      this.root.appendChild(wrap);
      return;
    }

    if (this.authState === "pending_confirm") {
      const card = el("section", "auth-card");
      card.appendChild(el("h2", "", "CONFIRM ON LAPTOP"));
      card.appendChild(
        el(
          "p",
          "muted",
          "Verify this 6-character SAS matches your laptop terminal and press y to authorize this browser."
        )
      );
      if (this.pendingSAS) {
        card.appendChild(el("div", "sas-box", this.pendingSAS));
      }
      card.appendChild(el("p", "mono muted", "WAITING FOR LAPTOP CONFIRMATION..."));
      wrap.appendChild(card);
      this.root.appendChild(wrap);
      return;
    }

    const form = el("form", "auth-card");
    const brand = el("div", "auth-brand");
    brand.append(el("h1", "", "ANTIGRAVITY POCKET"), el("span", "mono muted", "TAILNET"));

    const help = el(
      "p",
      "muted",
      "Run `pocketd connect` on your laptop, scan the QR code or paste the pairing code below, then confirm the 6-char SAS."
    );

    const codeInput = el("input", "field mono");
    codeInput.name = "code";
    codeInput.placeholder = "PAIRING CODE (e.g. ABCD-EFGH-IJKL-MNOP)";
    codeInput.value = this.pairCode;
    codeInput.required = true;
    codeInput.autocomplete = "one-time-code";

    const nameInput = el("input", "field mono");
    nameInput.name = "deviceName";
    nameInput.placeholder = "DEVICE NAME";
    nameInput.value = "iPhone Browser";

    const errEl = el("div", "err", this.pairError);
    if (!this.pairError) errEl.classList.add("hidden");

    const submit = el("button", "btn primary", "PAIR THIS DEVICE");
    submit.type = "submit";

    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      this.pairError = "";
      errEl.classList.add("hidden");
      submit.disabled = true;
      submit.textContent = "PAIRING...";
      try {
        const res = await exchangePairingCode(
          codeInput.value.trim(),
          nameInput.value.trim() || "Mobile Browser"
        );
        this.pendingSAS = res.sas || "";
        if (res.status === "approved") {
          this.enterAuthenticated();
        } else {
          this.authState = "pending_confirm";
          this.renderAuthScreen();
          this.startPendingPoll();
        }
      } catch (err) {
        this.pairError = (err as Error).message;
        errEl.textContent = this.pairError;
        errEl.classList.remove("hidden");
        submit.disabled = false;
        submit.textContent = "PAIR THIS DEVICE";
      }
    });

    form.append(brand, help, codeInput, nameInput, errEl, submit);
    wrap.appendChild(form);
    this.root.appendChild(wrap);
  }

  private startPendingPoll(): void {
    if (this.pendingPollTimer !== null) window.clearInterval(this.pendingPollTimer);
    this.pendingPollTimer = window.setInterval(async () => {
      try {
        await fetchSession();
        if (this.pendingPollTimer !== null) {
          window.clearInterval(this.pendingPollTimer);
          this.pendingPollTimer = null;
        }
        this.enterAuthenticated();
      } catch (err) {
        if (!(err instanceof APIError && err.code === "pending_confirmation")) {
          if (this.pendingPollTimer !== null) {
            window.clearInterval(this.pendingPollTimer);
            this.pendingPollTimer = null;
          }
          this.authState = "unauthenticated";
          this.pairError = "Pairing was denied or expired. Run `pocketd connect` again.";
          this.renderAuthScreen();
        }
      }
    }, 1500);
  }

  private enterAuthenticated(): void {
    this.authState = "authenticated";
    this.mountShell();
    this.refreshAll();
    this.disconnectWS?.();
    this.disconnectWS = connectEventStream(
      (ev) => this.handleStreamEvent(ev),
      (connected) => {
        this.wsConnected = connected;
        this.updateStatusDot();
      }
    );
  }

  // ---------- Authenticated Terminal Shell ----------

  private mountShell(): void {
    clear(this.root);
    const shell = el("div", "shell");
    this.shellEl = shell;

    const backdrop = el("div", "backdrop");
    backdrop.addEventListener("click", () => this.setDrawer(false));

    // Drawer (Projects + Conversations)
    const drawer = el("aside", "drawer");
    drawer.setAttribute("aria-label", "Projects and conversations");

    const drawerTop = el("div", "drawer-top");
    const brand = el("div", "drawer-brand");
    brand.append(el("span", "dot live"), el("span", "", "POCKET // PROJECTS"));
    drawerTop.append(brand, mkBtn("btn sm primary", "+ NEW", () => this.startNewThread("")));

    const drawerControls = el("div", "drawer-controls");
    const searchWrap = el("div", "search-row");
    searchWrap.appendChild(el("span", "mono muted", "/"));
    const searchInput = el("input");
    searchInput.type = "search";
    searchInput.placeholder = "filter projects or threads...";
    searchInput.setAttribute("aria-label", "Search conversations");
    searchInput.addEventListener("input", () => {
      this.search = searchInput.value;
      this.renderConversationList();
    });
    searchWrap.appendChild(searchInput);

    const filterRow = el("div", "filter-row");
    for (const [id, label] of [
      ["all", "ALL"],
      ["running", "RUN"],
      ["app", "APP"],
      ["acp", "ACP"],
      ["pinned", "PIN"],
    ] as [FilterMode, string][]) {
      const chip = mkBtn(id === this.filter ? "tag active" : "tag", label, () => {
        this.filter = id;
        for (const child of Array.from(filterRow.children)) {
          child.classList.toggle("active", (child as HTMLElement).dataset.filter === id);
        }
        this.renderConversationList();
      });
      chip.dataset.filter = id;
      filterRow.appendChild(chip);
    }
    drawerControls.append(searchWrap, filterRow);

    const convList = el("nav", "conv-list");
    this.convListEl = convList;

    const drawerFoot = el("div", "drawer-foot");
    this.drawerFootStatusEl = el("span", "muted", "HOST: CONNECTING");
    drawerFoot.append(
      this.drawerFootStatusEl,
      mkBtn("btn sm", "SETTINGS", () => this.openSettingsDialog())
    );

    drawer.append(drawerTop, drawerControls, convList, drawerFoot);

    // Main Terminal Column
    const main = el("div", "main");

    const topbar = el("header", "topbar");
    const topLeft = el("div", "topbar-left");
    const menuBtn = mkBtn("icon-btn menu-btn", "≡", () => this.setDrawer(!this.drawerOpen));
    menuBtn.setAttribute("aria-label", "Open projects drawer");

    this.statusDotEl = el("span", "dot");
    this.titleEl = el("div", "topbar-title", "POCKET // NEW");
    topLeft.append(menuBtn, this.statusDotEl, this.titleEl);

    const topRight = el("div", "topbar-right");
    const skillsBtn = mkBtn("btn sm", "/skills", () => this.openConfigDialog("skills"));

    const prefersLight =
      typeof window.matchMedia === "function" &&
      window.matchMedia("(prefers-color-scheme: light)").matches;
    const themeBtn = mkBtn("btn sm", prefersLight ? "DARK" : "LIGHT", () => this.toggleTheme());
    themeBtn.setAttribute("aria-label", "Toggle black and white theme");
    this.themeBtnEl = themeBtn;

    const artBtn = mkBtn("btn sm hidden", "ARTIFACTS", () => this.openArtifactsDialog());
    this.artifactsBtnEl = artBtn;

    topRight.append(artBtn, skillsBtn, themeBtn);
    topbar.append(topLeft, topRight);

    this.approvalStripEl = mkBtn("approval-strip hidden", "", () => this.openApprovalDialog());

    const toast = el("div", "toast hidden");
    this.toastEl = toast;

    const feed = el("main", "feed");
    const feedInner = el("div", "feed-inner");
    feed.appendChild(feedInner);
    this.feedEl = feed;
    this.feedInnerEl = feedInner;

    // Docked Terminal Composer
    const dock = el("footer", "composer-dock");
    const dockInner = el("div", "composer-inner");

    const skillPopup = el("div", "skill-popup hidden");
    skillPopup.setAttribute("role", "listbox");
    skillPopup.setAttribute("aria-label", "Matching skills");
    this.skillPopupEl = skillPopup;

    const metaRow = el("div", "composer-meta");
    this.composerMetaEl = metaRow;

    const inputRow = el("div", "composer-row");
    const promptSigil = el("span", "composer-prompt", "›");
    const textarea = el("textarea", "composer-input");
    textarea.rows = 1;
    textarea.placeholder = "Enter prompt or /skill...";
    textarea.addEventListener("input", () => {
      this.autoGrowTextarea();
      this.updateSlashPopup();
    });
    textarea.addEventListener("keydown", (e) => {
      if (this.slashMatches.length > 0) {
        if (e.key === "ArrowDown") {
          e.preventDefault();
          this.slashIndex = (this.slashIndex + 1) % this.slashMatches.length;
          this.renderSlashPopup();
          return;
        }
        if (e.key === "ArrowUp") {
          e.preventDefault();
          this.slashIndex = (this.slashIndex - 1 + this.slashMatches.length) % this.slashMatches.length;
          this.renderSlashPopup();
          return;
        }
        if (e.key === "Escape") {
          e.preventDefault();
          this.hideSlashPopup();
          return;
        }
        if (e.key === "Tab" || (e.key === "Enter" && !e.shiftKey)) {
          e.preventDefault();
          this.applySlashSkill(this.slashMatches[this.slashIndex]);
          return;
        }
      }
      if (e.key === "Enter" && !e.shiftKey) {
        e.preventDefault();
        void this.handleSubmit();
      }
    });
    this.composerInputEl = textarea;

    const sendBtn = mkBtn("btn primary sm", "SEND", () => void this.handleSubmit());
    this.sendBtnEl = sendBtn;

    inputRow.append(promptSigil, textarea, sendBtn);
    dockInner.append(skillPopup, metaRow, inputRow);
    dock.appendChild(dockInner);

    // Native <dialog> Modals
    this.configDialogEl = el("dialog", "sheet");
    this.approvalDialogEl = el("dialog", "sheet");
    this.artifactsDialogEl = el("dialog", "sheet");
    this.settingsDialogEl = el("dialog", "sheet");

    main.append(topbar, this.approvalStripEl, feed, dock);
    shell.append(
      backdrop,
      drawer,
      main,
      toast,
      this.configDialogEl,
      this.approvalDialogEl,
      this.artifactsDialogEl,
      this.settingsDialogEl
    );
    this.root.appendChild(shell);

    this.renderComposerMeta();
    this.renderWelcome();
  }

  private setDrawer(open: boolean): void {
    this.drawerOpen = open;
    this.shellEl?.classList.toggle("drawer-open", open);
  }

  private updateStatusDot(): void {
    if (!this.statusDotEl) return;
    this.statusDotEl.classList.toggle("live", this.wsConnected);
    this.statusDotEl.title = this.wsConnected ? "Live WebSocket connected" : "Reconnecting...";
    if (this.drawerFootStatusEl) {
      const hostLabel = this.host?.hostName ? this.host.hostName : "HOST";
      this.drawerFootStatusEl.textContent = `${hostLabel}: ${this.wsConnected ? "LIVE" : "SYNC"}`;
    }
  }

  private autoGrowTextarea(): void {
    const ta = this.composerInputEl;
    if (!ta) return;
    ta.style.height = "auto";
    ta.style.height = `${Math.min(ta.scrollHeight, 150)}px`;
  }

  private startNewThread(projectId: string): void {
    this.selectedId = null;
    this.activeConv = null;
    this.steps = [];
    this.hasMoreSteps = false;
    this.loadingEarlier = false;
    this.openDetailsKeys.clear();
    this.artifacts = [];
    this.streamText = "";
    this.streamThinking = "";
    this.streamThinkingOpen = false;
    this.newProjectId = projectId;
    const proj = this.projects.find((p) => p.id === projectId);
    this.newCwd = proj?.path || "";
    this.updateTopbar();
    this.renderConversationList();
    this.renderComposerMeta();
    this.renderWelcome();
    this.setDrawer(false);
    void this.loadSkills(projectId);
    this.composerInputEl?.focus();
  }

  // ---------- Data Fetching & Live Events ----------

  private async refreshAll(): Promise<void> {
    try {
      const [h, p, c, a] = await Promise.all([
        fetchHostInfo(),
        fetchProjects().catch(() => ({ projects: [] as Project[] })),
        fetchConversations(false),
        fetchApprovals(),
      ]);
      this.host = h;
      this.projects = p.projects || [];
      this.conversations = c.conversations || [];
      this.approvals = a.approvals || [];

      if (h.acpAvailable && this.newEngine === "app" && !h.appConnected) {
        this.newEngine = "acp";
      } else if (!h.acpAvailable) {
        this.newEngine = "app";
      }

      if (this.selectedMode === "turbo" && !h.allowRemoteTurbo) {
        this.selectedMode = "review";
      }

      this.updateStatusDot();
      this.updateApprovalStrip();
      this.renderConversationList();
      this.renderComposerMeta();
      await this.loadSkills(this.activeConv?.projectId || this.newProjectId);

      if (this.selectedId) {
        await this.loadConversation(this.selectedId);
      }
    } catch (err) {
      if (err instanceof APIError && err.status === 401) {
        this.authState = err.code === "pending_confirmation" ? "pending_confirm" : "unauthenticated";
        this.disconnectWS?.();
        this.renderAuthScreen();
      }
    }
  }

  private hideSlashPopup(): void {
    this.slashMatches = [];
    this.slashIndex = 0;
    this.slashStart = -1;
    if (this.skillPopupEl) {
      clear(this.skillPopupEl);
      this.skillPopupEl.classList.add("hidden");
    }
  }

  private updateSlashPopup(): void {
    const ta = this.composerInputEl;
    if (!ta || this.skills.length === 0) {
      this.hideSlashPopup();
      return;
    }
    const cursor = ta.selectionStart ?? ta.value.length;
    const found = findSlashSkillQuery(ta.value, cursor);
    if (!found) {
      this.hideSlashPopup();
      return;
    }
    const matches = filterSkills(this.skills, found.query);
    if (matches.length === 0) {
      this.hideSlashPopup();
      return;
    }
    this.slashStart = found.start;
    this.slashMatches = matches;
    if (this.slashIndex >= matches.length) this.slashIndex = 0;
    this.renderSlashPopup();
  }

  private renderSlashPopup(): void {
    const box = this.skillPopupEl;
    if (!box) return;
    clear(box);
    if (this.slashMatches.length === 0) {
      box.classList.add("hidden");
      return;
    }
    this.slashMatches.forEach((sk, idx) => {
      const item = renderSkillRow(sk, idx === this.slashIndex, () => this.applySlashSkill(sk));
      item.setAttribute("role", "option");
      box.appendChild(item);
    });
    box.classList.remove("hidden");
  }

  private applySlashSkill(sk: SkillSummary): void {
    const ta = this.composerInputEl;
    if (!ta) return;
    const cursor = ta.selectionStart ?? ta.value.length;
    const start = this.slashStart >= 0 ? this.slashStart : cursor;
    const insert = `Use the ${sk.name} skill: `;
    ta.value = `${ta.value.slice(0, start)}${insert}${ta.value.slice(cursor)}`;
    const nextPos = start + insert.length;
    ta.setSelectionRange?.(nextPos, nextPos);
    this.hideSlashPopup();
    this.autoGrowTextarea();
    ta.focus();
  }

  private syncModelFromConversation(conv: Conversation, steps: MessageStep[]): void {
    let rawModel = conv.model || "";
    if (!rawModel) {
      for (let i = steps.length - 1; i >= 0; i--) {
        if (steps[i].model) {
          rawModel = steps[i].model!;
          break;
        }
      }
    }
    const parsed = parseModelSpec(rawModel);
    if (parsed) {
      this.selectedModel = parsed.model;
      this.selectedThinking = parsed.thinking;
    }
    if (conv.mode === "review" || conv.mode === "auto" || conv.mode === "turbo") {
      this.selectedMode =
        conv.mode === "turbo" && !this.host?.allowRemoteTurbo ? "review" : conv.mode;
    }
  }

  private async loadSkills(projectId: string): Promise<void> {
    try {
      const res = await fetchSkills(projectId || undefined);
      this.skills = res.skills || [];
      this.updateSlashPopup();
    } catch {
      // keep existing skills list if fetch fails
    }
  }

  private async loadConversation(id: string): Promise<void> {
    this.selectedId = id;
    this.streamText = "";
    this.streamThinking = "";
    this.streamThinkingOpen = false;
    this.hasMoreSteps = false;
    this.loadingEarlier = false;
    this.openDetailsKeys.clear();
    this.setDrawer(false);
    this.renderConversationList();

    try {
      const detail = await fetchConversationDetail(id);
      if (this.selectedId !== id) return;
      this.activeConv = detail.conversation;
      this.steps = detail.steps || [];
      this.hasMoreSteps = Boolean(detail.hasMore);
      this.artifacts = detail.artifacts || [];
      this.syncModelFromConversation(detail.conversation, this.steps);
      this.updateTopbar();
      this.renderComposerMeta();
      this.renderTimeline(true);
      void this.loadSkills(detail.conversation.projectId || "");
    } catch (err) {
      this.showToast(`Load failed: ${(err as Error).message}`);
    }
  }

  private async loadEarlierSteps(): Promise<void> {
    const convId = this.selectedId;
    if (!convId || this.loadingEarlier || this.steps.length === 0) return;
    this.loadingEarlier = true;
    const firstIdx = this.steps[0].stepIndex;
    const prevHeight = this.feedEl?.scrollHeight ?? 0;

    try {
      const detail = await fetchConversationDetail(convId, { beforeStep: firstIdx });
      if (this.selectedId !== convId) return;
      const seen = new Set(this.steps.map((s) => s.stepIndex));
      const older = (detail.steps || []).filter((s) => !seen.has(s.stepIndex));
      this.steps = [...older, ...this.steps];
      this.hasMoreSteps = Boolean(detail.hasMore) && older.length > 0;
      this.renderTimeline(false);
      if (this.feedEl) {
        this.feedEl.scrollTop += Math.max(0, this.feedEl.scrollHeight - prevHeight);
      }
    } catch (err) {
      this.showToast(`Load earlier failed: ${(err as Error).message}`);
    } finally {
      this.loadingEarlier = false;
    }
  }

  private handleStreamEvent(ev: StreamEvent): void {
    switch (ev.type) {
      case "conversation.updated": {
        const conv = ev.payload as Conversation;
        const idx = this.conversations.findIndex((c) => c.id === conv.id);
        if (idx >= 0) this.conversations[idx] = conv;
        else this.conversations.unshift(conv);
        if (this.activeConv?.id === conv.id) {
          this.activeConv = conv;
          this.updateTopbar();
          this.renderComposerMeta();
        }
        this.renderConversationList();
        break;
      }
      case "message.step": {
        const p = ev.payload as { conversationId: string; step: MessageStep };
        if (p.conversationId === this.selectedId) {
          this.streamText = "";
          this.streamThinking = "";
          this.streamThinkingOpen = false;
          const existing = this.steps.findIndex((s) => s.stepIndex === p.step.stepIndex);
          if (existing >= 0) {
            this.steps[existing] = p.step;
            this.renderTimeline(true);
          } else {
            this.steps.push(p.step);
            if (this.steps.length === 1 || this.isTraceOnlyStep(p.step)) {
              this.renderTimeline(true);
            } else {
              this.appendStepNode(p.step);
            }
          }
          this.flushStreamNode();
          this.scrollFeedToBottom();
        }
        break;
      }
      case "stream.delta": {
        const d = ev.payload as StreamDelta;
        if (d.conversationId !== this.selectedId) return;
        if (d.kind === "text" && d.text) {
          this.streamText += d.text;
          this.scheduleStreamFlush();
        } else if (d.kind === "thinking" && d.text) {
          this.streamThinking += d.text;
          this.scheduleStreamFlush();
        } else if (d.kind === "done") {
          this.streamText = "";
          this.streamThinking = "";
          this.streamThinkingOpen = false;
          this.flushStreamNode();
          void this.loadConversation(d.conversationId);
        } else if (d.kind === "error" && d.text) {
          this.showToast(`Error: ${d.text}`);
        }
        break;
      }
      case "approval.requested": {
        const req = ev.payload as ApprovalRequest;
        if (!this.approvals.some((a) => a.id === req.id)) {
          this.approvals.unshift(req);
        }
        this.updateApprovalStrip();
        if (this.approvalDialogEl?.open) this.renderApprovalDialogBody();
        break;
      }
      case "approval.resolved": {
        const p = ev.payload as { id: string };
        this.approvals = this.approvals.filter((a) => a.id !== p.id);
        this.updateApprovalStrip();
        if (this.approvalDialogEl?.open) {
          if (this.approvals.length === 0) this.approvalDialogEl.close();
          else this.renderApprovalDialogBody();
        }
        break;
      }
      case "host.status": {
        const patch = ev.payload as Partial<HostInfo>;
        if (this.host) {
          this.host = { ...this.host, ...patch };
          if (this.settingsDialogEl?.open) this.renderSettingsDialogBody();
        }
        break;
      }
    }
  }

  private scheduleStreamFlush(): void {
    if (this.streamRAF !== null) return;
    this.streamRAF = window.requestAnimationFrame(() => {
      this.streamRAF = null;
      this.flushStreamNode();
    });
  }

  private flushStreamNode(): void {
    if (!this.feedInnerEl) return;
    if (!this.streamText && !this.streamThinking) {
      if (this.streamLiveEl) {
        this.streamLiveEl.remove();
        this.streamLiveEl = null;
      }
      return;
    }
    if (!this.streamLiveEl) {
      const box = el("article", "msg msg-assistant");
      const head = el("div", "msg-head");
      head.append(el("strong", "", "■ STREAMING"), el("span", "", "LIVE"));
      box.appendChild(head);
      this.streamLiveEl = box;
      this.feedInnerEl.appendChild(box);
    }
    while (this.streamLiveEl.children.length > 1) {
      this.streamLiveEl.lastChild?.remove();
    }
    if (this.streamThinking && this.showTrace) {
      const fold = el("details", "fold fold-thinking");
      fold.open = this.streamThinkingOpen;
      fold.addEventListener("toggle", () => {
        this.streamThinkingOpen = fold.open;
      });
      const sum = el("summary");
      sum.append(
        el("span", "", `[+] thinking · ${formatCharCount(this.streamThinking.length)}`),
        el("span", "", "live")
      );
      const foot = el("div", "fold-foot");
      const closeBtn = el("button", "btn sm", "CLOSE THINKING");
      closeBtn.type = "button";
      closeBtn.addEventListener("click", () => {
        this.streamThinkingOpen = false;
        fold.open = false;
      });
      foot.appendChild(closeBtn);
      fold.append(sum, el("pre", "fold-body", this.streamThinking), foot);
      this.streamLiveEl.appendChild(fold);
    }
    if (this.streamText) {
      const textWrap = el("div", "msg-reply");
      textWrap.appendChild(renderMarkdown(this.streamText));
      textWrap.appendChild(el("span", "stream-cursor"));
      this.streamLiveEl.appendChild(textWrap);
    }
    this.scrollFeedToBottom();
  }

  // ---------- Rendering Helpers ----------

  private projectName(projectId?: string): string {
    if (!projectId || projectId === "outside-of-project") return "";
    const found = this.projects.find((p) => p.id === projectId);
    return found ? found.name : projectId.slice(0, 8);
  }

  private updateTopbar(): void {
    if (this.titleEl) {
      if (this.activeConv) {
        const pName = this.projectName(this.activeConv.projectId);
        this.titleEl.textContent = pName
          ? `${pName} / ${this.activeConv.title}`
          : this.activeConv.title;
      } else {
        const pName = this.projectName(this.newProjectId);
        this.titleEl.textContent = pName ? `${pName} // NEW` : "POCKET // NEW";
      }
    }
    if (this.artifactsBtnEl) {
      if (this.artifacts.length > 0) {
        this.artifactsBtnEl.textContent = `FILES (${this.artifacts.length})`;
        this.artifactsBtnEl.classList.remove("hidden");
      } else {
        this.artifactsBtnEl.classList.add("hidden");
      }
    }
  }

  private updateApprovalStrip(): void {
    if (!this.approvalStripEl) return;
    if (this.approvals.length === 0) {
      this.approvalStripEl.classList.add("hidden");
      return;
    }
    const first = this.approvals[0];
    clear(this.approvalStripEl);
    this.approvalStripEl.append(
      el("span", "", `! ${this.approvals.length} APPROVAL PENDING`),
      el("span", "", `${first.toolName} → [REVIEW]`)
    );
    this.approvalStripEl.classList.remove("hidden");
  }

  private renderConversationList(): void {
    const list = this.convListEl;
    if (!list) return;
    clear(list);

    const q = this.search.trim().toLowerCase();
    const filtered = this.conversations.filter((c) => {
      if (this.filter === "running" && c.runState !== "RUNNING") return false;
      if (this.filter === "app" && c.source !== "app") return false;
      if (this.filter === "acp" && c.source !== "acp") return false;
      if (this.filter === "pinned" && !c.pinned) return false;
      if (q) {
        const pName = this.projectName(c.projectId).toLowerCase();
        const hay = `${c.title} ${c.summary || ""} ${pName}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    const groups = groupConversationsByProject(
      this.projects,
      filtered,
      this.filter === "all" && !q
    );

    if (groups.every((g) => g.conversations.length === 0) && groups.length === 1 && q) {
      list.appendChild(el("div", "mono muted", "NO MATCHING THREADS"));
      return;
    }

    const frag = document.createDocumentFragment();
    for (const grp of groups) {
      const section = el("section", "proj-group");
      const key = grp.projectId || "__scratch__";
      const collapsed = this.collapsedProjects.has(key);

      const head = el("div", "proj-head");
      const toggle = mkBtn(
        "proj-toggle",
        `${collapsed ? "▸" : "▾"} ${grp.name} (${grp.conversations.length})`,
        () => {
          if (this.collapsedProjects.has(key)) this.collapsedProjects.delete(key);
          else this.collapsedProjects.add(key);
          this.renderConversationList();
        }
      );
      const addBtn = mkBtn("btn sm", "+ NEW", () => this.startNewThread(grp.projectId));
      addBtn.setAttribute("aria-label", `New thread in ${grp.name}`);

      head.append(toggle, addBtn);
      section.appendChild(head);

      if (!collapsed) {
        if (grp.conversations.length === 0) {
          section.appendChild(el("div", "conv-meta", "  (empty - tap + NEW)"));
        } else {
          for (const c of grp.conversations) {
            const btn = mkBtn(c.id === this.selectedId ? "conv-item active" : "conv-item", "", () => {
              void this.loadConversation(c.id);
            });
            const info = el("div", "conv-item-main");
            info.append(
              el("div", "conv-title", c.title),
              el("div", "conv-meta", `${c.source.toUpperCase()}${c.model ? ` · ${c.model}` : ""}`)
            );
            btn.append(
              info,
              el(
                "span",
                c.runState === "RUNNING" ? "conv-state running" : "conv-state",
                c.runState === "RUNNING" ? "[RUN]" : "IDLE"
              )
            );
            section.appendChild(btn);
          }
        }
      }
      frag.appendChild(section);
    }
    list.appendChild(frag);
  }

  private renderWelcome(): void {
    const inner = this.feedInnerEl;
    if (!inner) return;
    clear(inner);
    this.streamLiveEl = null;

    const welcome = el("section", "welcome");
    const pName = this.projectName(this.newProjectId);
    welcome.append(
      el("h1", "", pName ? `PROJECT // ${pName}` : "ANTIGRAVITY POCKET"),
      el(
        "p",
        "muted",
        pName
          ? `Start a new conversation directly inside ${pName}, or pick an existing thread from [≡].`
          : "Private monochrome terminal bridge over Tailscale. Select a project or enter a prompt below."
      )
    );

    const grid = el("div", "starter-grid");
    for (const prompt of STARTER_PROMPTS) {
      grid.appendChild(
        mkBtn("starter-card", `› ${prompt}`, () => {
          if (this.composerInputEl) {
            this.composerInputEl.value = prompt;
            this.autoGrowTextarea();
            this.composerInputEl.focus();
          }
        })
      );
    }

    welcome.appendChild(grid);
    inner.appendChild(welcome);
  }

  private isTraceOnlyStep(step: MessageStep): boolean {
    if (step.role === "tool" || step.role === "system") return true;
    if (step.role === "assistant") {
      const hasText = Boolean(step.content && step.content.trim().length > 0);
      const hasTrace = Boolean(step.thinking || (step.toolCalls && step.toolCalls.length > 0));
      return !hasText && hasTrace;
    }
    return false;
  }

  private bindFoldState(details: HTMLDetailsElement, key: string): void {
    if (this.openDetailsKeys.has(key)) details.open = true;
    details.addEventListener("toggle", () => {
      if (details.open) this.openDetailsKeys.add(key);
      else this.openDetailsKeys.delete(key);
    });
  }

  private buildFoldFoot(
    target: HTMLDetailsElement,
    key: string,
    closeLabel: string,
    extraBtn?: HTMLButtonElement
  ): HTMLElement {
    const foot = el("div", "fold-foot");
    if (extraBtn) foot.appendChild(extraBtn);
    foot.appendChild(
      mkBtn("btn sm", closeLabel, () => {
        this.openDetailsKeys.delete(key);
        target.open = false;
      })
    );
    return foot;
  }

  private buildLoadFullButton(step: MessageStep): HTMLButtonElement | undefined {
    if (!step.truncated || !this.selectedId) return undefined;
    const convId = this.selectedId;
    const loadBtn = mkBtn("btn sm", "LOAD FULL OUTPUT", async () => {
      loadBtn.disabled = true;
      loadBtn.textContent = "LOADING...";
      try {
        const { step: full } = await fetchFullStep(convId, step.stepIndex);
        const idx = this.steps.findIndex((s) => s.stepIndex === step.stepIndex);
        if (idx >= 0) this.steps[idx] = full;
        this.renderTimeline(false);
      } catch (err) {
        this.showToast(`Full step error: ${(err as Error).message}`);
        loadBtn.disabled = false;
        loadBtn.textContent = "LOAD FULL OUTPUT";
      }
    });
    return loadBtn;
  }

  private makeFold(
    cls: string,
    key: string,
    left: string,
    right: string,
    bodyText: string,
    closeLabel: string,
    extraBtn?: HTMLButtonElement
  ): HTMLDetailsElement {
    const fold = el("details", cls);
    this.bindFoldState(fold, key);
    const sum = el("summary");
    sum.append(el("span", "", left), el("span", "", right));
    fold.append(
      sum,
      el("pre", "fold-body", bodyText),
      this.buildFoldFoot(fold, key, closeLabel, extraBtn)
    );
    return fold;
  }

  private buildThinkingFold(stepIndex: number, thinking: string): HTMLDetailsElement {
    return this.makeFold(
      "fold fold-thinking",
      `think:${stepIndex}`,
      `[+] thinking · ${formatCharCount(thinking.length)}`,
      "expand",
      thinking,
      "CLOSE THINKING"
    );
  }

  private buildToolCallFold(
    stepIndex: number,
    callIndex: number,
    tc: NonNullable<MessageStep["toolCalls"]>[number]
  ): HTMLDetailsElement {
    const bodyText = [
      tc.args ? JSON.stringify(tc.args, null, 2) : "",
      tc.output ? `\n--- OUTPUT ---\n${tc.output}` : "",
    ]
      .filter(Boolean)
      .join("\n");
    return this.makeFold(
      "fold",
      `tc:${stepIndex}:${callIndex}`,
      `[+] tool: ${tc.name}`,
      tc.status ? `[${tc.status.toUpperCase()}]` : "args",
      bodyText || "(no output)",
      "CLOSE TOOL"
    );
  }

  private buildToolOutputFold(step: MessageStep): HTMLDetailsElement {
    const isSys = step.role === "system";
    const content = step.content || "(no output)";
    const lines = content.split(/\r?\n/).length;
    return this.makeFold(
      "fold",
      `${isSys ? "sys" : "out"}:${step.stepIndex}`,
      `[+] ${isSys ? "system" : "output"} #${step.stepIndex} · ${summarizeLine(content)}`,
      lines > 1 ? `${lines} lines` : "expand",
      content,
      isSys ? "CLOSE SYSTEM" : "CLOSE OUTPUT",
      this.buildLoadFullButton(step)
    );
  }

  private buildTraceGroupNode(traceSteps: MessageStep[]): HTMLDetailsElement {
    const firstIdx = traceSteps[0].stepIndex;
    const lastIdx = traceSteps[traceSteps.length - 1].stepIndex;
    const key = `tg:${firstIdx}`;

    let thoughts = 0;
    let tools = 0;
    let outputs = 0;
    let systems = 0;
    for (const s of traceSteps) {
      if (s.thinking) thoughts++;
      if (s.toolCalls?.length) tools += s.toolCalls.length;
      if (s.role === "tool") outputs++;
      if (s.role === "system") systems++;
    }

    const parts: string[] = [];
    if (systems > 0) parts.push(`${systems} system`);
    if (thoughts > 0) parts.push(`${thoughts} ${thoughts === 1 ? "thought" : "thoughts"}`);
    if (tools > 0) parts.push(`${tools} ${tools === 1 ? "tool" : "tools"}`);
    if (outputs > 0) parts.push(`${outputs} ${outputs === 1 ? "output" : "outputs"}`);

    const group = el("details", "trace-group");
    this.bindFoldState(group, key);

    const sum = el("summary");
    sum.append(
      el("span", "", `[+] trace · ${parts.join(" · ") || `${traceSteps.length} steps`}`),
      el("span", "", firstIdx === lastIdx ? `#${firstIdx}` : `#${firstIdx}–#${lastIdx}`)
    );

    const items = el("div", "trace-items");
    for (const s of traceSteps) {
      if (s.role === "tool" || s.role === "system") {
        items.appendChild(this.buildToolOutputFold(s));
        continue;
      }
      if (s.thinking) {
        items.appendChild(this.buildThinkingFold(s.stepIndex, s.thinking));
      }
      if (s.toolCalls && s.toolCalls.length > 0) {
        s.toolCalls.forEach((tc, idx) => {
          items.appendChild(this.buildToolCallFold(s.stepIndex, idx, tc));
        });
      }
      const loadBtn = this.buildLoadFullButton(s);
      if (loadBtn) items.appendChild(loadBtn);
    }

    group.append(sum, items, this.buildFoldFoot(group, key, "CLOSE TRACE"));
    return group;
  }

  private renderTimeline(scrollToBottom = true): void {
    const inner = this.feedInnerEl;
    if (!inner) return;
    clear(inner);
    this.streamLiveEl = null;

    if (this.steps.length === 0) {
      inner.appendChild(el("p", "mono muted", "NO MESSAGES YET. ENTER A PROMPT BELOW."));
      return;
    }

    const frag = document.createDocumentFragment();

    if (this.hasMoreSteps) {
      const olderBtn = el("button", "btn sm load-older-btn", "LOAD EARLIER STEPS");
      olderBtn.type = "button";
      olderBtn.addEventListener("click", () => void this.loadEarlierSteps());
      frag.appendChild(olderBtn);
    }

    let renderedCount = 0;
    let i = 0;
    while (i < this.steps.length) {
      if (this.isTraceOnlyStep(this.steps[i])) {
        const run: MessageStep[] = [];
        while (i < this.steps.length && this.isTraceOnlyStep(this.steps[i])) {
          run.push(this.steps[i]);
          i++;
        }
        if (this.showTrace) {
          frag.appendChild(this.buildTraceGroupNode(run));
          renderedCount++;
        }
      } else {
        frag.appendChild(this.buildStepNode(this.steps[i]));
        renderedCount++;
        i++;
      }
    }

    if (renderedCount === 0) {
      frag.appendChild(
        el("p", "mono muted", "TRACE HIDDEN - TAP [trace: off] BELOW TO SHOW THINKING & TOOLS.")
      );
    }

    inner.appendChild(frag);
    this.flushStreamNode();
    if (scrollToBottom) this.scrollFeedToBottom();
  }

  private appendStepNode(step: MessageStep): void {
    if (!this.feedInnerEl) return;
    const node = this.buildStepNode(step);
    if (this.streamLiveEl && this.streamLiveEl.parentElement === this.feedInnerEl) {
      this.feedInnerEl.insertBefore(node, this.streamLiveEl);
    } else {
      this.feedInnerEl.appendChild(node);
    }
  }

  private buildStepNode(step: MessageStep): HTMLElement {
    const isUser = step.role === "user";
    const article = el("article", isUser ? "msg msg-user" : "msg msg-assistant");

    const head = el("div", "msg-head");
    const roleLabel = isUser
      ? "› YOU"
      : step.role === "assistant"
      ? `■ ANTIGRAVITY${step.model ? ` · ${step.model}` : ""}`
      : `· ${step.role.toUpperCase()}`;
    head.append(
      el("strong", "", roleLabel),
      el("span", "", `#${step.stepIndex}`)
    );
    article.appendChild(head);

    if (this.showTrace && step.thinking) {
      article.appendChild(this.buildThinkingFold(step.stepIndex, step.thinking));
    }

    if (this.showTrace && step.toolCalls && step.toolCalls.length > 0) {
      step.toolCalls.forEach((tc, idx) => {
        article.appendChild(this.buildToolCallFold(step.stepIndex, idx, tc));
      });
    }

    if (step.role === "tool" || step.role === "system") {
      article.appendChild(this.buildToolOutputFold(step));
      return article;
    }

    if (step.content) {
      const body = el("div", isUser ? "" : "msg-reply");
      if (isUser) {
        const p = el("div");
        p.style.whiteSpace = "pre-wrap";
        p.textContent = step.content;
        body.appendChild(p);
      } else {
        body.appendChild(renderMarkdown(step.content));
      }
      article.appendChild(body);
    }

    const loadBtn = this.buildLoadFullButton(step);
    if (loadBtn) article.appendChild(loadBtn);

    return article;
  }

  private renderComposerMeta(): void {
    const row = this.composerMetaEl;
    if (!row) return;
    clear(row);

    const active = this.activeConv;
    if (this.composerInputEl) {
      if (!active) {
        const pName = this.projectName(this.newProjectId);
        this.composerInputEl.placeholder = pName
          ? `New thread in ${pName}...`
          : "Start a new conversation...";
      } else if (active.source === "app") {
        this.composerInputEl.placeholder = "Reply (continues in live ACP session)...";
      } else {
        this.composerInputEl.placeholder = "Send message...";
      }
    }

    if (active) {
      const pName = this.projectName(active.projectId);
      if (pName) {
        row.appendChild(el("span", "tag", `proj: ${pName}`));
      }
      row.append(
        mkBtn("tag active", formatModelBadge(this.selectedModel, this.selectedThinking), () =>
          this.openConfigDialog("config")
        ),
        mkBtn("tag", `${active.source.toUpperCase()} · ${this.selectedMode}`, () =>
          this.openConfigDialog("config")
        )
      );
      if (active.capabilities.canCancel && active.runState === "RUNNING") {
        row.appendChild(
          mkBtn("btn sm", "STOP", async () => {
            try {
              await cancelConversation(active.id);
              this.showToast("Cancellation requested.");
            } catch (err) {
              this.showToast((err as Error).message);
            }
          })
        );
      }
      row.append(
        mkBtn(
          this.showTrace ? "tag active" : "tag",
          this.showTrace ? "trace: on" : "trace: off",
          () => {
            this.showTrace = !this.showTrace;
            this.renderComposerMeta();
            this.renderTimeline(false);
          }
        ),
        mkBtn("tag", "+ skill", () => this.openConfigDialog("skills"))
      );
      return;
    }

    // New conversation quick controls
    const projLabel = this.projectName(this.newProjectId) || "scratch";
    row.append(
      mkBtn("tag", `proj: ${projLabel}`, () => this.openConfigDialog("config")),
      mkBtn("tag active", formatModelBadge(this.selectedModel, this.selectedThinking), () =>
        this.openConfigDialog("config")
      ),
      mkBtn("tag", `mode: ${this.selectedMode}`, () => this.openConfigDialog("config")),
      mkBtn("tag", `engine: ${this.newEngine}`, () => {
        this.newEngine = this.newEngine === "app" ? "acp" : "app";
        this.renderComposerMeta();
      }),
      mkBtn("tag", "+ skill", () => this.openConfigDialog("skills"))
    );
  }

  private scrollFeedToBottom(): void {
    if (!this.feedEl) return;
    this.feedEl.scrollTop = this.feedEl.scrollHeight;
  }

  // ---------- Composer Submission ----------

  private async handleSubmit(): Promise<void> {
    const ta = this.composerInputEl;
    if (!ta || this.sending) return;
    const text = ta.value.trim();
    if (!text) return;

    this.sending = true;
    if (this.sendBtnEl) this.sendBtnEl.disabled = true;

    try {
      if (!this.activeConv) {
        const res = await createConversation({
          engine: this.newEngine,
          prompt: text,
          projectId: this.newProjectId || undefined,
          cwd: this.newEngine === "acp" ? this.newCwd.trim() || undefined : undefined,
          model: this.selectedModel || undefined,
          thinking: this.selectedModel ? this.selectedThinking : undefined,
          mode: this.selectedMode,
        });
        ta.value = "";
        this.autoGrowTextarea();
        this.conversations.unshift(res.conversation);
        this.renderConversationList();
        await this.loadConversation(res.conversation.id);
      } else if (this.activeConv.source === "app") {
        const proj = this.projects.find((p) => p.id === this.activeConv?.projectId);
        const res = await continueInACP(
          this.activeConv.id,
          text,
          proj?.path || this.newCwd || undefined,
          {
            model: this.selectedModel || undefined,
            thinking: this.selectedModel ? this.selectedThinking : undefined,
            mode: this.selectedMode,
          }
        );
        ta.value = "";
        this.hideSlashPopup();
        this.autoGrowTextarea();
        this.conversations.unshift(res.conversation);
        this.renderConversationList();
        await this.loadConversation(res.conversation.id);
        this.showToast("Continued in live ACP session.");
      } else {
        await sendMessage(this.activeConv.id, text);
        ta.value = "";
        this.hideSlashPopup();
        this.autoGrowTextarea();
      }
    } catch (err) {
      this.showToast((err as Error).message);
    } finally {
      this.sending = false;
      if (this.sendBtnEl) this.sendBtnEl.disabled = false;
    }
  }

  // ---------- Native <dialog> Sheets (Session Config & Skills, Approvals, Artifacts, Settings) ----------

  private openConfigDialog(focusSection: "config" | "skills"): void {
    const dlg = this.configDialogEl;
    if (!dlg) return;
    this.renderConfigDialogBody(focusSection);
    if (!dlg.open) dlg.showModal();
  }

  private async applySessionConfigUpdate(): Promise<void> {
    this.renderComposerMeta();
    const active = this.activeConv;
    if (!active) return;
    if (active.source === "acp") {
      try {
        const { conversation } = await updateConversation(active.id, {
          model: this.selectedModel,
          thinking: this.selectedModel ? this.selectedThinking : undefined,
          mode: this.selectedMode,
        });
        this.activeConv = conversation;
        const idx = this.conversations.findIndex((c) => c.id === conversation.id);
        if (idx >= 0) this.conversations[idx] = conversation;
        this.renderConversationList();
        this.renderComposerMeta();
        this.showToast(
          `Updated: ${formatModelBadge(this.selectedModel, this.selectedThinking)} (${this.selectedMode})`
        );
      } catch (err) {
        this.showToast((err as Error).message);
      }
    } else {
      this.showToast(
        `Next reply: ${formatModelBadge(this.selectedModel, this.selectedThinking)} (${this.selectedMode})`
      );
    }
  }

  private renderConfigDialogBody(focusSection: "config" | "skills"): void {
    const dlg = this.configDialogEl;
    if (!dlg) return;
    clear(dlg);

    const head = el("div", "sheet-head");
    head.append(
      el(
        "span",
        "",
        focusSection === "skills"
          ? "SKILLS // CONFIG"
          : this.activeConv
          ? "SESSION // CONFIG"
          : "NEW SESSION // CONFIG"
      ),
      mkBtn("btn sm", "DONE", () => dlg.close())
    );

    const body = el("div", "sheet-body");

    if (!this.activeConv) {
      // 1. Project selector
      const projSec = el("div");
      projSec.appendChild(el("div", "section-label", "PROJECT WORKSPACE"));
      const select = el("select", "field mono");
      select.setAttribute("aria-label", "Project workspace");
      const noneOpt = el("option", "", "Scratch / Outside Project");
      noneOpt.value = "";
      select.appendChild(noneOpt);
      for (const p of this.projects) {
        const opt = el("option", "", p.name);
        opt.value = p.id;
        select.appendChild(opt);
      }
      select.value = this.newProjectId;
      select.addEventListener("change", () => {
        this.newProjectId = select.value;
        const proj = this.projects.find((p) => p.id === this.newProjectId);
        this.newCwd = proj?.path || "";
        this.updateTopbar();
        this.renderComposerMeta();
        this.renderWelcome();
        void this.loadSkills(this.newProjectId).then(() => {
          if (dlg.open) this.renderConfigDialogBody(focusSection);
        });
      });
      projSec.appendChild(select);
      body.appendChild(projSec);

      // 2. Engine selector
      const engSec = el("div");
      engSec.appendChild(el("div", "section-label", "ENGINE"));
      const engGrid = el("div", "opt-grid-2");
      for (const eng of [
        { id: "app" as const, label: "DESKTOP APP" },
        { id: "acp" as const, label: "LIVE ACP" },
      ]) {
        engGrid.appendChild(
          mkBtn(this.newEngine === eng.id ? "tag active" : "tag", eng.label, () => {
            this.newEngine = eng.id;
            this.renderComposerMeta();
            this.renderConfigDialogBody(focusSection);
          })
        );
      }
      engSec.appendChild(engGrid);
      body.appendChild(engSec);
    }

    // 3. Model selector (available for both new and active conversations)
    const modelSec = el("div");
    modelSec.appendChild(el("div", "section-label", "MODEL"));
    const modelGrid = el("div", "opt-grid-2");
    for (const m of MODEL_OPTIONS) {
      modelGrid.appendChild(
        mkBtn(
          this.selectedModel === m.id ? "tag active" : "tag",
          `${m.label.toUpperCase()} (${m.tag})`,
          () => {
            this.selectedModel = m.id;
            if (!m.supportsXHigh && this.selectedThinking === "xhigh") {
              this.selectedThinking = "high";
            }
            this.renderConfigDialogBody(focusSection);
            void this.applySessionConfigUpdate();
          }
        )
      );
    }
    modelSec.appendChild(modelGrid);
    body.appendChild(modelSec);

    // 4. Thinking effort
    const activeModelOpt = MODEL_OPTIONS.find((m) => m.id === this.selectedModel);
    if (activeModelOpt?.supportsThinking) {
      const thinkSec = el("div");
      thinkSec.appendChild(el("div", "section-label", "THINKING EFFORT"));
      const thinkGrid = el("div", "opt-grid-4");
      for (const t of THINKING_OPTIONS) {
        const disabled = t.id === "xhigh" && !activeModelOpt.supportsXHigh;
        const b = mkBtn(
          this.selectedThinking === t.id ? "tag active" : disabled ? "tag locked" : "tag",
          t.label,
          () => {
            this.selectedThinking = t.id;
            this.renderConfigDialogBody(focusSection);
            void this.applySessionConfigUpdate();
          }
        );
        b.disabled = disabled;
        thinkGrid.appendChild(b);
      }
      thinkSec.appendChild(thinkGrid);
      body.appendChild(thinkSec);
    }

    // 5. Execution Mode (ACP)
    const modeSec = el("div");
    const modeLbl = el("div", "section-label");
    modeLbl.append(
      el("span", "", "EXECUTION MODE (ACP)"),
      el("span", "", this.host?.allowRemoteTurbo ? "TURBO UNLOCKED" : "HOST-GATED")
    );
    modeSec.appendChild(modeLbl);
    const modeGrid = el("div", "opt-grid-3");
    for (const m of MODE_OPTIONS) {
      const locked = m.id === "turbo" && !this.host?.allowRemoteTurbo;
      modeGrid.appendChild(
        mkBtn(
          this.selectedMode === m.id ? "tag active" : locked ? "tag locked" : "tag",
          locked ? "TURBO [LOCK]" : m.label,
          () => {
            if (locked) {
              this.showToast("Locked on host. Run: pocketd config set allow-remote-turbo true");
              return;
            }
            this.selectedMode = m.id;
            this.renderConfigDialogBody(focusSection);
            void this.applySessionConfigUpdate();
          }
        )
      );
    }
    modeSec.appendChild(modeGrid);
    body.appendChild(modeSec);

    // 6. Available Skills (always accessible, tap to insert into prompt)
    const skillsSec = el("div");
    const sLbl = el("div", "section-label");
    sLbl.append(
      el("span", "", `AVAILABLE SKILLS (${this.skills.length})`),
      el("span", "", "TAP TO INSERT")
    );
    skillsSec.appendChild(sLbl);

    if (this.skills.length === 0) {
      skillsSec.appendChild(el("div", "mono muted", "No skills discovered for this scope."));
    } else {
      const listBox = el("div", "skill-list");
      for (const sk of this.skills) {
        listBox.appendChild(
          renderSkillRow(sk, false, () => {
            if (this.composerInputEl) {
              const prefix = `Use the ${sk.name} skill: `;
              const cur = this.composerInputEl.value;
              this.composerInputEl.value = cur ? `${cur}\n${prefix}` : prefix;
              this.autoGrowTextarea();
              this.composerInputEl.focus();
            }
            dlg.close();
            this.showToast(`Inserted skill: ${sk.name}`);
          })
        );
      }
      skillsSec.appendChild(listBox);
    }
    body.appendChild(skillsSec);

    dlg.append(head, body);
  }

  private openApprovalDialog(): void {
    const dlg = this.approvalDialogEl;
    if (!dlg) return;
    this.renderApprovalDialogBody();
    if (!dlg.open) dlg.showModal();
  }

  private renderApprovalDialogBody(): void {
    const dlg = this.approvalDialogEl;
    if (!dlg) return;
    clear(dlg);

    const body = el("div", "sheet-body");
    if (this.approvals.length === 0) {
      body.appendChild(el("p", "mono muted", "No pending approvals."));
    } else {
      for (const req of this.approvals) {
        const card = el("div", "card-box");
        const top = el("div", "row-between mono");
        top.append(el("strong", "", `TOOL: ${req.toolName}`), el("span", "muted", req.source.toUpperCase()));
        card.appendChild(top);
        if (req.cwd) card.appendChild(el("div", "mono muted", `cwd: ${req.cwd}`));
        if (req.args) card.appendChild(el("pre", "fold-body", JSON.stringify(req.args, null, 2)));
        const actions = el("div", "opt-grid-2");
        const decide = (cls: string, label: string, decision: "allow" | "deny") => {
          const b = mkBtn(cls, label, async () => {
            b.disabled = true;
            try {
              await resolveApproval(req.id, decision);
              this.approvals = this.approvals.filter((a) => a.id !== req.id);
              this.updateApprovalStrip();
              if (this.approvals.length === 0) dlg.close();
              else this.renderApprovalDialogBody();
            } catch (err) {
              this.showToast((err as Error).message);
              b.disabled = false;
            }
          });
          return b;
        };
        actions.append(decide("btn primary", "[ ALLOW ONCE ]", "allow"), decide("btn", "[ DENY ]", "deny"));
        card.appendChild(actions);
        body.appendChild(card);
      }
    }

    dlg.append(sheetHead(`! TOOL APPROVALS (${this.approvals.length})`, "CLOSE", dlg), body);
  }

  private openArtifactsDialog(): void {
    const dlg = this.artifactsDialogEl;
    if (!dlg || !this.selectedId || this.artifacts.length === 0) return;
    const convId = this.selectedId;
    clear(dlg);

    const body = el("div", "sheet-body");
    const tabs = el("div", "artifact-tabs");
    const viewer = el("div", "card-box");

    let loadSeq = 0;
    const loadArt = async (art: Artifact) => {
      const seq = ++loadSeq;
      for (const child of Array.from(tabs.children)) {
        child.classList.toggle("active", (child as HTMLElement).dataset.path === art.path);
      }
      clear(viewer);
      viewer.appendChild(el("div", "mono muted", `LOADING ${art.name}...`));
      if (art.contentType.startsWith("image/") && !art.contentType.includes("svg")) {
        clear(viewer);
        const img = el("img");
        img.src = `/api/v1/conversations/${encodeURIComponent(convId)}/artifacts/${art.path
          .split("/")
          .map(encodeURIComponent)
          .join("/")}`;
        img.alt = art.name;
        img.style.maxWidth = "100%";
        img.style.height = "auto";
        viewer.appendChild(img);
        return;
      }
      try {
        const text = await fetchArtifactText(convId, art.path);
        if (seq !== loadSeq) return;
        clear(viewer);
        viewer.appendChild(
          art.name.endsWith(".md") || art.contentType.includes("markdown")
            ? renderMarkdown(text)
            : el("pre", "fold-body", text)
        );
      } catch (err) {
        if (seq !== loadSeq) return;
        clear(viewer);
        viewer.appendChild(el("div", "err", (err as Error).message));
      }
    };

    for (const art of this.artifacts) {
      const tab = mkBtn("tag", art.name, () => void loadArt(art));
      tab.dataset.path = art.path;
      tabs.appendChild(tab);
    }

    body.append(tabs, viewer);
    dlg.append(sheetHead(`ARTIFACTS (${this.artifacts.length})`, "CLOSE", dlg), body);
    if (!dlg.open) dlg.showModal();
    void loadArt(this.artifacts[0]);
  }

  private openSettingsDialog(): void {
    const dlg = this.settingsDialogEl;
    if (!dlg) return;
    this.renderSettingsDialogBody();
    if (!dlg.open) dlg.showModal();
  }

  private renderSettingsDialogBody(): void {
    const dlg = this.settingsDialogEl;
    if (!dlg) return;
    clear(dlg);

    const body = el("div", "sheet-body");

    if (this.host) {
      const infoCard = el("div", "card-box mono");
      infoCard.append(
        el("div", "", `HOST: ${this.host.hostName} (pocketd ${this.host.version})`),
        el("div", "muted", `TAILNET: ${this.host.tailscale?.httpsUrl || "local"}`),
        el(
          "div",
          "muted",
          `APP: ${this.host.appConnected ? "ONLINE" : "OFFLINE"} · ACP: ${
            this.host.acpAvailable ? "READY" : "INSTALL agy"
          }`
        ),
        el(
          "div",
          "muted",
          `REMOTE TURBO: ${this.host.allowRemoteTurbo ? "UNLOCKED" : "LOCKED (HOST-ONLY)"}`
        )
      );
      body.appendChild(infoCard);

      const approvalCard = el("div", "card-box");
      const row = el("div", "row-between");
      const label = el("div");
      label.append(
        el("div", "mono", "MOBILE APPROVAL MODE"),
        el("div", "muted", "Pause desktop tool calls for phone approval")
      );
      row.append(
        label,
        mkBtn(
          this.host.mobileApprovalMode ? "btn primary sm" : "btn sm",
          this.host.mobileApprovalMode ? "ON" : "OFF",
          async () => {
            if (!this.host) return;
            const next = !this.host.mobileApprovalMode;
            try {
              await updateMobileSettings({ mobileApprovalMode: next });
              this.host.mobileApprovalMode = next;
              this.renderSettingsDialogBody();
              this.showToast(`Mobile Approval Mode: ${next ? "ON" : "OFF"}`);
            } catch (err) {
              this.showToast((err as Error).message);
            }
          }
        )
      );
      approvalCard.appendChild(row);
      body.appendChild(approvalCard);
    }

    const pushCard = el("div", "card-box");
    pushCard.appendChild(el("div", "mono", "WEB PUSH ALERTS (IOS PWA)"));
    const pushActions = el("div", "opt-grid-2");
    pushActions.append(
      mkBtn("btn sm", "ENABLE PUSH", async () => {
        try {
          await subscribeWebPush();
          this.showToast("Web Push enabled.");
        } catch (err) {
          this.showToast((err as Error).message);
        }
      }),
      mkBtn("btn sm", "TEST ALERT", async () => {
        try {
          await sendTestPush();
          this.showToast("Test push sent.");
        } catch (err) {
          this.showToast((err as Error).message);
        }
      })
    );
    pushCard.appendChild(pushActions);
    body.appendChild(pushCard);

    body.appendChild(
      mkBtn("btn", "SIGN OUT & REVOKE DEVICE", async () => {
        try {
          await logoutSession();
        } catch {
          // ignore network error during logout
        }
        dlg.close();
        this.disconnectWS?.();
        this.authState = "unauthenticated";
        this.renderAuthScreen();
      })
    );

    dlg.append(sheetHead("HOST SETTINGS", "CLOSE", dlg), body);
  }
}
