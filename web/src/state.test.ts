import { describe, expect, it } from "vitest";
import {
  filterSkills,
  findSlashSkillQuery,
  formatModelBadge,
  groupConversationsByProject,
  parseModelSpec,
} from "./state";
import type { Conversation, Project, SkillSummary } from "./types";

function makeConv(overrides: Partial<Conversation> = {}): Conversation {
  return {
    id: "conv-1",
    source: "acp",
    title: "Thread",
    runState: "IDLE",
    pinned: false,
    starred: false,
    archived: false,
    createdAt: "2026-12-16T10:00:00Z",
    updatedAt: "2026-12-16T10:05:00Z",
    capabilities: {
      canReply: true,
      canCancel: true,
      canContinueInAcp: false,
      hasArtifacts: false,
    },
    ...overrides,
  };
}

describe("state helpers", () => {
  describe("groupConversationsByProject", () => {
    const projects: Project[] = [
      { id: "proj-zeta", name: "Zeta", path: "/work/zeta" },
      { id: "proj-alpha", name: "Alpha", path: "/work/alpha" },
      { id: "proj-beta", name: "Beta", path: "/work/beta" },
    ];

    it("sorts projects with conversations before empty projects and alphabetically within each group", () => {
      const convs = [
        makeConv({ id: "c1", projectId: "proj-zeta", title: "Zeta thread" }),
        makeConv({ id: "c2", projectId: "proj-beta", title: "Beta thread" }),
      ];

      const groups = groupConversationsByProject(projects, convs);

      expect(groups.map((g) => g.name)).toEqual(["Beta", "Zeta", "Alpha"]);
      expect(groups[0].conversations.map((c) => c.id)).toEqual(["c2"]);
      expect(groups[1].conversations.map((c) => c.id)).toEqual(["c1"]);
      expect(groups[2].conversations).toEqual([]);
    });

    it("routes outside-of-project and missing projectId into Scratch / Outside Project", () => {
      const convs = [
        makeConv({ id: "c-app", projectId: "outside-of-project", title: "Outside" }),
        makeConv({ id: "c-empty", projectId: "", title: "Empty" }),
        makeConv({ id: "c-undef", title: "Undefined" }),
        makeConv({ id: "c-alpha", projectId: "proj-alpha", title: "Alpha thread" }),
      ];

      const groups = groupConversationsByProject(projects, convs);
      const scratch = groups[groups.length - 1];

      expect(scratch.projectId).toBe("");
      expect(scratch.name).toBe("Scratch / Outside Project");
      expect(scratch.conversations.map((c) => c.id)).toEqual(["c-app", "c-empty", "c-undef"]);
    });

    it("creates a fallback group label for unknown projectId values", () => {
      const convs = [
        makeConv({
          id: "c-unknown",
          projectId: "deadbeef12345678",
          cwd: "/tmp/unknown-repo",
        }),
      ];

      const groups = groupConversationsByProject([], convs);

      expect(groups).toHaveLength(1);
      expect(groups[0]).toEqual({
        projectId: "deadbeef12345678",
        name: "Project deadbeef",
        path: "/tmp/unknown-repo",
        conversations: [convs[0]],
      });
    });

    it("filters empty projects when includeEmptyProjects is false", () => {
      const convs = [makeConv({ id: "c1", projectId: "proj-zeta" })];

      const groups = groupConversationsByProject(projects, convs, false);

      expect(groups.map((g) => g.projectId)).toEqual(["proj-zeta"]);
    });

    it("keeps a Scratch / Outside Project placeholder when includeEmptyProjects is false and no threads exist", () => {
      const groups = groupConversationsByProject(projects, [], false);

      expect(groups).toHaveLength(1);
      expect(groups[0].name).toBe("Scratch / Outside Project");
      expect(groups[0].conversations).toEqual([]);
    });
  });

  describe("formatModelBadge", () => {
    it("formats known model with thinking level", () => {
      expect(formatModelBadge("gemini-4-neon", "high")).toBe("neon · high");
      expect(formatModelBadge("gemini-4-neon", "xhigh")).toBe("neon · xhigh");
      expect(formatModelBadge("gemini-4-hydrogen", "xhigh")).toBe("hydrogen · xhigh");
    });

    it("clamps xhigh to high for models that do not support xhigh", () => {
      expect(formatModelBadge("gemini-4-carbon", "xhigh")).toBe("carbon · high");
      expect(formatModelBadge("gemini-4-carbon", "medium")).toBe("carbon · medium");
    });

    it("returns model: default for empty or unknown model IDs", () => {
      expect(formatModelBadge("", "high")).toBe("model: default");
      expect(formatModelBadge("unknown-model", "high")).toBe("model: default");
    });
  });

  describe("parseModelSpec", () => {
    it("parses model IDs with thinking suffixes and clamps unsupported xhigh", () => {
      expect(parseModelSpec("gemini-4-neon-xhigh")).toEqual({
        model: "gemini-4-neon",
        thinking: "xhigh",
      });
      expect(parseModelSpec("gemini-4-carbon-xhigh")).toEqual({
        model: "gemini-4-carbon",
        thinking: "high",
      });
      expect(parseModelSpec("gemini-4-carbon-medium")).toEqual({
        model: "gemini-4-carbon",
        thinking: "medium",
      });
      expect(parseModelSpec("gemini-4-hydrogen")).toEqual({
        model: "gemini-4-hydrogen",
        thinking: "high",
      });
      expect(parseModelSpec("")).toBeNull();
      expect(parseModelSpec("unknown-model")).toBeNull();
    });
  });

  describe("slash skill query & filtering", () => {
    it("detects / queries at start or after whitespace and ignores paths inside words", () => {
      expect(findSlashSkillQuery("/", 1)).toEqual({ start: 0, query: "" });
      expect(findSlashSkillQuery("/dep", 4)).toEqual({ start: 0, query: "dep" });
      expect(findSlashSkillQuery("please run /cit", 15)).toEqual({ start: 11, query: "cit" });
      expect(findSlashSkillQuery("https://example.com/path", 24)).toBeNull();
      expect(findSlashSkillQuery("/deploy done", 12)).toBeNull();
    });

    it("prioritizes prefix matches over substring matches", () => {
      const skills: SkillSummary[] = [
        { name: "auto-deploy", description: "CI helper", scope: "global" },
        { name: "deploy-check", description: "Verify release", scope: "project" },
        { name: "lint", description: "Check deploy config", scope: "plugin" },
      ];
      expect(filterSkills(skills, "dep").map((s) => s.name)).toEqual([
        "deploy-check",
        "auto-deploy",
        "lint",
      ]);
      expect(filterSkills(skills, "", 2)).toHaveLength(2);
    });
  });
});
