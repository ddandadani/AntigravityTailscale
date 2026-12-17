import type {
  Conversation,
  ExecutionMode,
  Project,
  SkillSummary,
  ThinkingLevel,
} from "./types";

/**
 * Frontend MVC Model layer:
 * Pure state descriptors, selectable catalogs, and deterministic grouping helpers.
 * Kept completely decoupled from DOM rendering (ui.ts) and HTTP transport (api.ts)
 * so contributors can edit state/options independently.
 */

export interface ModelOption {
  id: string;
  label: string;
  tag: string;
  supportsThinking: boolean;
  supportsXHigh: boolean;
}

export const MODEL_OPTIONS: readonly ModelOption[] = [
  { id: "gemini-4-neon", label: "Neon", tag: "4", supportsThinking: true, supportsXHigh: true },
  { id: "gemini-4-carbon", label: "Carbon", tag: "4", supportsThinking: true, supportsXHigh: false },
  { id: "gemini-4-hydrogen", label: "Hydrogen", tag: "fast", supportsThinking: true, supportsXHigh: true },
  { id: "", label: "Default", tag: "auto", supportsThinking: false, supportsXHigh: false },
];

export const THINKING_OPTIONS: readonly { id: ThinkingLevel; label: string }[] = [
  { id: "low", label: "LOW" },
  { id: "medium", label: "MED" },
  { id: "high", label: "HIGH" },
  { id: "xhigh", label: "XHIGH" },
];

export const MODE_OPTIONS: readonly { id: ExecutionMode; label: string }[] = [
  { id: "review", label: "REVIEW" },
  { id: "auto", label: "AUTO" },
  { id: "turbo", label: "TURBO" },
];

export const STARTER_PROMPTS: readonly string[] = [
  "Summarize current git status & pending work",
  "Run the test suite and report any failures",
  "Audit recent changes for security edge cases",
  "List open TODOs in this workspace",
];

export interface ProjectGroup {
  projectId: string;
  name: string;
  path: string;
  conversations: Conversation[];
}

/**
 * Groups conversations by Antigravity Project while preserving Projects that
 * currently have 0 conversations so the user can still start a new thread in them.
 */
export function groupConversationsByProject(
  projects: readonly Project[],
  conversations: readonly Conversation[],
  includeEmptyProjects = true
): ProjectGroup[] {
  const byID = new Map<string, ProjectGroup>();
  for (const p of projects) {
    byID.set(p.id, {
      projectId: p.id,
      name: p.name,
      path: p.path || "",
      conversations: [],
    });
  }

  const ungrouped: Conversation[] = [];
  for (const c of conversations) {
    const pid = (c.projectId || "").trim();
    if (pid && pid !== "outside-of-project") {
      let grp = byID.get(pid);
      if (!grp) {
        grp = {
          projectId: pid,
          name: `Project ${pid.slice(0, 8)}`,
          path: c.cwd || "",
          conversations: [],
        };
        byID.set(pid, grp);
      }
      grp.conversations.push(c);
    } else {
      ungrouped.push(c);
    }
  }

  const ordered = Array.from(byID.values())
    .filter((g) => includeEmptyProjects || g.conversations.length > 0)
    .sort((a, b) => {
      // Projects with active/recent conversations float above empty projects.
      if ((a.conversations.length > 0) !== (b.conversations.length > 0)) {
        return a.conversations.length > 0 ? -1 : 1;
      }
      return a.name.toLowerCase().localeCompare(b.name.toLowerCase());
    });

  if (ungrouped.length > 0 || ordered.length === 0) {
    ordered.push({
      projectId: "",
      name: "Scratch / Outside Project",
      path: "",
      conversations: ungrouped,
    });
  }
  return ordered;
}

export function formatModelBadge(modelId: string, thinking: ThinkingLevel): string {
  const opt = MODEL_OPTIONS.find((m) => m.id === modelId);
  if (!opt || !opt.id) return "model: default";
  if (!opt.supportsThinking) return opt.label.toLowerCase();
  const level = !opt.supportsXHigh && thinking === "xhigh" ? "high" : thinking;
  return `${opt.label.toLowerCase()} · ${level}`;
}

export function parseModelSpec(raw?: string): { model: string; thinking: ThinkingLevel } | null {
  const s = (raw || "").trim().toLowerCase();
  if (!s) return null;
  const m = s.match(/^(.*)-(low|medium|high|xhigh)$/);
  const base = m ? m[1] : s;
  const opt = MODEL_OPTIONS.find((o) => o.id === base);
  if (!opt || !opt.id) return null;
  let thinking: ThinkingLevel = (m ? m[2] : "high") as ThinkingLevel;
  if (!opt.supportsXHigh && thinking === "xhigh") thinking = "high";
  return { model: opt.id, thinking };
}

export function findSlashSkillQuery(
  text: string,
  cursorPos: number
): { start: number; query: string } | null {
  const before = text.slice(0, Math.max(0, cursorPos));
  const m = before.match(/(?:^|\s)\/([a-zA-Z0-9_-]*)$/);
  if (!m) return null;
  const slashIdx = before.lastIndexOf("/");
  return { start: slashIdx, query: m[1] };
}

export function filterSkills(
  skills: readonly SkillSummary[],
  query: string,
  limit = 6
): SkillSummary[] {
  const q = query.trim().toLowerCase();
  if (!q) return skills.slice(0, limit);
  const starts: SkillSummary[] = [];
  const contains: SkillSummary[] = [];
  for (const sk of skills) {
    const name = sk.name.toLowerCase();
    if (name.startsWith(q)) starts.push(sk);
    else if (name.includes(q) || (sk.description || "").toLowerCase().includes(q)) contains.push(sk);
  }
  return starts.concat(contains).slice(0, limit);
}
