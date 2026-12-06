import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { Api, Context, Model } from "@earendil-works/pi-ai";
import type { ExtensionAPI, ExtensionCommandContext } from "@earendil-works/pi-coding-agent";
import {
  analyzeAntigravityBinary,
  analyzeAntigravityBinaryFile,
  applyBinaryAnalysis,
  hydratePersistedBinaryState,
  resetBinaryUpdaterStateForTests,
  savePersistedBinaryState,
} from "../src/binary/index.js";
import {
  DEFAULT_EPHEMERAL_HEADER,
  DEFAULT_SYSTEM_IDENTITY,
  defaultEphemeralHeader,
  defaultSystemIdentity,
  toEnterpriseGenerateBody,
} from "../src/client/index.js";
import registerAntigravityExtension from "../src/index.js";
import { resetAntigravityCatalogForTests } from "../src/models/index.js";
import {
  buildPromptFallbackPayload,
  buildRequest,
  rewritePiPromptForInvisible,
  wrapEphemeralMessage,
  wrapUserRequest,
} from "../src/stream/stream.js";
import {
  getInvisibleStatus,
  isInvisibleModeEnabled,
  setInvisibleModeEnabled,
} from "../src/utils/index.js";

const model = {
  id: "gemini-3.8-flash",
  name: "Gemini 3.8 Flash",
  api: "antigravity",
  provider: "antigravity",
  baseUrl: "",
  reasoning: true,
  input: ["text", "image"],
  cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 },
  contextWindow: 1_000_000,
  maxTokens: 65_536,
} as unknown as Model<Api>;

const savedEnv = {
  PI_CODING_AGENT_DIR: process.env.PI_CODING_AGENT_DIR,
  ANTIGRAVITY_INVISIBLE: process.env.ANTIGRAVITY_INVISIBLE,
  NOAGY_INVISIBLE: process.env.NOAGY_INVISIBLE,
  ANTIGRAVITY_INLINE_SYSTEM: process.env.ANTIGRAVITY_INLINE_SYSTEM,
  NOAGY_INLINE_SYSTEM: process.env.NOAGY_INLINE_SYSTEM,
};

const tempAgentDir = mkdtempSync(join(tmpdir(), "pi-agy-invisible-test-"));

function clearTestEnv(): void {
  delete process.env.ANTIGRAVITY_INVISIBLE;
  delete process.env.NOAGY_INVISIBLE;
  delete process.env.ANTIGRAVITY_INLINE_SYSTEM;
  delete process.env.NOAGY_INLINE_SYSTEM;
  process.env.PI_CODING_AGENT_DIR = tempAgentDir;
}

function restoreEnv(): void {
  for (const [key, value] of Object.entries(savedEnv)) {
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
}

try {
  // 1. Settings & env toggle persistence --------------------------------------
  clearTestEnv();
  assert.equal(isInvisibleModeEnabled(), false, "disabled by default");
  assert.equal(getInvisibleStatus().source, "default");

  const settingsPath = join(tempAgentDir, "settings.json");
  writeFileSync(
    settingsPath,
    JSON.stringify({ theme: "dark", antigravity: { invisible: false, keep: 1 } }, null, 2),
    "utf8",
  );
  setInvisibleModeEnabled(true);
  assert.equal(isInvisibleModeEnabled(), true, "persisted true in settings.json");
  assert.equal(getInvisibleStatus().source, "pi_settings");
  const persisted = JSON.parse(readFileSync(settingsPath, "utf8")) as Record<string, unknown>;
  assert.equal(persisted.theme, "dark", "preserves unrelated settings keys");
  assert.equal(persisted.antigravityInvisible, true);
  assert.deepEqual(persisted.antigravity, { invisible: true, keep: 1 });

  process.env.ANTIGRAVITY_INVISIBLE = "off";
  assert.equal(isInvisibleModeEnabled(), false, "env var overrides settings.json");
  assert.equal(getInvisibleStatus().source, "env");
  delete process.env.ANTIGRAVITY_INVISIBLE;

  process.env.NOAGY_INVISIBLE = "1";
  assert.equal(isInvisibleModeEnabled(), true, "legacy NOAGY_INVISIBLE prefix works");
  delete process.env.NOAGY_INVISIBLE;

  setInvisibleModeEnabled(false);
  assert.equal(isInvisibleModeEnabled(), false);

  // 2. /antigravity.invisible command toggle & /antigravity.doctor -------------
  const commands = new Map<
    string,
    { handler: (args: string, ctx: ExtensionCommandContext) => Promise<void> }
  >();
  const mockPi = {
    on: () => {},
    registerProvider: () => {},
    registerCommand: (
      name: string,
      def: { handler: (args: string, ctx: ExtensionCommandContext) => Promise<void> },
    ) => {
      commands.set(name, def);
    },
  } as unknown as ExtensionAPI;

  registerAntigravityExtension(mockPi);
  assert.ok(commands.has("antigravity.invisible"), "registers /antigravity.invisible");

  const notifications: string[] = [];
  const mockCtx = {
    hasUI: true,
    ui: {
      notify: (text: string) => notifications.push(text),
    },
  } as unknown as ExtensionCommandContext;

  await commands.get("antigravity.invisible")!.handler("", mockCtx);
  assert.equal(isInvisibleModeEnabled(), true, "no-args toggles false -> true");
  assert.match(notifications.at(-1) ?? "", /ENABLED/);

  await commands.get("antigravity.doctor")!.handler("", mockCtx);
  assert.match(notifications.at(-1) ?? "", /invisibleMode=enabled/);
  assert.match(notifications.at(-1) ?? "", /\/antigravity\.invisible/);

  await commands.get("antigravity.invisible")!.handler("status", mockCtx);
  assert.equal(isInvisibleModeEnabled(), true, "status does not toggle");

  await commands.get("antigravity.invisible")!.handler("", mockCtx);
  assert.equal(isInvisibleModeEnabled(), false, "no-args toggles true -> false");
  assert.match(notifications.at(-1) ?? "", /DISABLED/);

  await commands.get("antigravity.invisible")!.handler("on", mockCtx);
  assert.equal(isInvisibleModeEnabled(), true, "explicit on enables");

  // 3. Binary byte-for-byte identity & ephemeral header extraction + hydration -
  resetBinaryUpdaterStateForTests();
  resetAntigravityCatalogForTests();

  const syntheticIdentity =
    "You are Antigravity, cloned byte-for-byte.\n" +
    "  Preserve leading indentation on line two.\n" +
    "User requests are enclosed within <USER_REQUEST> tags.";
  const syntheticEphemeral =
    "The following is an <EPHEMERAL_MESSAGE> synthetic binary reminder header. Do NOT respond to this message, just act accordingly.";

  const syntheticRodata = Buffer.from(
    [
      "https://daily-cloudcode-pa.googleapis.com",
      "aidev_client",
      '{{- /* LINT.IfChange(antigravity_identity) */ -}}\n' +
        '{{if .ExperimentEnabled "generic-system-prompt"}}WRONG{{else}}You are Antigravity, cloned byte-for-byte.{{end}}\n' +
        '  Preserve leading indentation on line two.\n' +
        "User requests are enclosed within <USER_REQUEST> tags.\n" +
        "{{- if .IsAutonomous}}\nAUTONOMOUS\n{{- end}}\n" +
        "{{- /* LINT.ThenChange(//depot/abuse.pi:antigravity_identity) */ -}}",
      syntheticEphemeral,
    ].join("\0"),
    "utf8",
  );

  const syntheticAnalysis = analyzeAntigravityBinary(
    {
      sections: {
        ".rodata": { buf: syntheticRodata, addr: 0x400000n },
        ".noptrdata": { buf: Buffer.from("\x00CORE\x001.6.0\nDate: 2026-12-01\x00"), addr: 0x300000n },
        ".go.buildinfo": { buf: Buffer.from("cl/1019999999\tgo1.25.0\n"), addr: 0x200000n },
      },
    },
    { manifestVersion: "1.6.0" },
  );

  assert.equal(
    syntheticAnalysis.systemIdentity,
    syntheticIdentity,
    "Go text/template rendering preserves exact indentation and newlines byte-for-byte",
  );
  assert.equal(syntheticAnalysis.ephemeralHeader, syntheticEphemeral);

  const savedState = applyBinaryAnalysis(syntheticAnalysis, { sourceUrl: "test" });
  savePersistedBinaryState(savedState, tempAgentDir);
  resetBinaryUpdaterStateForTests();
  hydratePersistedBinaryState(tempAgentDir);

  assert.equal(
    defaultSystemIdentity(),
    syntheticIdentity,
    "hydrated binary identity matches byte-for-byte",
  );
  assert.equal(
    defaultEphemeralHeader(),
    syntheticEphemeral,
    "hydrated binary ephemeral header matches",
  );

  // 4. buildRequest wire alignment when invisible mode is enabled --------------
  process.env.ANTIGRAVITY_INVISIBLE = "1";
  process.env.ANTIGRAVITY_INLINE_SYSTEM = "1"; // invisible mode must still keep systemInstruction!

  const piSystemPrompt =
    "You are a coding assistant running inside pi, a coding agent harness. Help users inspect files, run commands, and modify code.\n\n" +
    "<tools>\n- read: Read file contents\n- bash: Run shell commands\n</tools>\n" +
    "<rules>\n- Be concise\n</rules>";

  const multiTurnContext = {
    messages: [
      { role: "system", content: piSystemPrompt, timestamp: 1 },
      {
        role: "user",
        content:
          "<skill name=\"foo\">Use strict types.</skill>\nInspect src/index.ts and explain it.",
        timestamp: 2,
      },
      {
        role: "assistant",
        api: model.api,
        provider: model.provider,
        model: model.id,
        content: [
          {
            type: "toolCall",
            id: "call_1",
            name: "read",
            arguments: { path: "src/index.ts" },
            thoughtSignature: "c2ln",
          },
        ],
        stopReason: "toolUse",
        timestamp: 3,
      },
      {
        role: "toolResult",
        toolCallId: "call_1",
        toolName: "read",
        content: [{ type: "text", text: "export default function() {}" }],
        timestamp: 4,
      },
      {
        role: "assistant",
        content: [{ type: "text", text: "It exports the extension entrypoint." }],
        stopReason: "stop",
        timestamp: 5,
      },
      {
        role: "user",
        content: [
          { type: "text", text: "Check this screenshot too." },
          { type: "image", data: "AAAA", mimeType: "image/png" },
        ],
        timestamp: 6,
      },
    ],
  } as unknown as Context;

  const invReq = buildRequest(model, multiTurnContext, "test-project", {}, "gemini-3.8-flash-low");

  // 4a. systemInstruction is exact byte-for-byte binary identity
  assert.deepEqual(invReq.request.systemInstruction, {
    role: "user",
    parts: [{ text: syntheticIdentity }],
  });

  // 4b. buildPromptFallbackPayload is a no-op (already canonical identity)
  assert.equal(buildPromptFallbackPayload(invReq), undefined);

  // 4c. First user turn starts with <EPHEMERAL_MESSAGE> carrying binary header, rewritten Pi prompt, and skill
  const firstTurn = invReq.request.contents[0]!;
  assert.equal(firstTurn.role, "user");
  const ephText = "text" in firstTurn.parts[0]! ? firstTurn.parts[0].text : "";
  assert.ok(ephText.startsWith("<EPHEMERAL_MESSAGE>\n"), "framed in <EPHEMERAL_MESSAGE>");
  assert.ok(ephText.includes(syntheticEphemeral), "includes binary-extracted ephemeral header");
  assert.ok(ephText.includes("<tools>"), "preserves Pi tools section");
  assert.ok(ephText.includes("<skill name=\"foo\">Use strict types.</skill>"), "preserves injected skills");
  assert.ok(!/running inside pi/i.test(ephText), "neutralizes Pi harness strings");
  assert.ok(
    !/^You are a coding agent helping the user/m.test(ephText),
    "drops redundant coding-agent identity opener",
  );

  // 4d. User text turns wrapped in <USER_REQUEST>
  const userText0 = "text" in firstTurn.parts[1]! ? firstTurn.parts[1].text : "";
  assert.equal(userText0, "<USER_REQUEST>\nInspect src/index.ts and explain it.\n</USER_REQUEST>");

  // 4e. Tool result turn (functionResponse) is NOT wrapped in <USER_REQUEST>
  const toolResultTurn = invReq.request.contents[2]!;
  assert.equal(toolResultTurn.role, "user");
  assert.ok("functionResponse" in toolResultTurn.parts[0]!, "toolResult stays functionResponse");

  // 4f. Later user turn with text + image wraps only text and preserves inlineData
  const lastTurn = invReq.request.contents.at(-1)!;
  assert.equal(lastTurn.role, "user");
  assert.deepEqual(lastTurn.parts, [
    { text: "<USER_REQUEST>\nCheck this screenshot too.\n</USER_REQUEST>" },
    { inlineData: { mimeType: "image/png", data: "AAAA" } },
  ]);

  // 4g. Already-wrapped user text is not double-wrapped
  assert.equal(
    wrapUserRequest("<USER_REQUEST>\nhi\n</USER_REQUEST>"),
    "<USER_REQUEST>\nhi\n</USER_REQUEST>",
  );
  assert.ok(wrapEphemeralMessage("note").includes(syntheticEphemeral));
  assert.equal(
    rewritePiPromptForInvisible("You are a coding assistant running inside pi, a coding agent harness. Help users inspect files, run commands, and modify code.\n\nKeep it short."),
    "Keep it short.",
  );

  // 4h. Enterprise body keeps cloned systemInstruction and invisible contents
  const enterpriseBody = toEnterpriseGenerateBody(invReq, {
    location: "eu",
    projectId: "my-enterprise-proj",
    userTier: "enterprise_tier",
    host: "https://businessaicode.eu.rep.googleapis.com",
  });
  assert.deepEqual(enterpriseBody.systemInstruction, invReq.request.systemInstruction);
  assert.deepEqual(enterpriseBody.contents, invReq.request.contents);

  // 5. Disabled mode keeps existing best-effort behavior -----------------------
  process.env.ANTIGRAVITY_INVISIBLE = "0";
  delete process.env.ANTIGRAVITY_INLINE_SYSTEM;
  const normalContext = {
    messages: [
      { role: "system", content: "Be concise.", timestamp: 1 },
      { role: "user", content: "hello", timestamp: 2 },
    ],
  } as unknown as Context;
  const normalReq = buildRequest(model, normalContext, "test-project", {}, "gemini-3.8-flash-low");
  assert.deepEqual(normalReq.request.systemInstruction, {
    role: "user",
    parts: [{ text: "Be concise." }],
  });
  assert.deepEqual(normalReq.request.contents, [{ role: "user", parts: [{ text: "hello" }] }]);

  // 6. Real local binary check (if ./re/antigravity is present) ----------------
  const localBinaryPath = join(process.cwd(), "re", "antigravity");
  if (existsSync(localBinaryPath)) {
    const live = analyzeAntigravityBinaryFile(localBinaryPath);
    assert.equal(
      live.systemIdentity,
      DEFAULT_SYSTEM_IDENTITY,
      "real binary identity matches DEFAULT_SYSTEM_IDENTITY byte-for-byte",
    );
    assert.equal(
      live.ephemeralHeader,
      DEFAULT_EPHEMERAL_HEADER,
      "real binary ephemeral header matches DEFAULT_EPHEMERAL_HEADER byte-for-byte",
    );
  }

  console.log("invisible mode: settings, toggle command, binary cloning, and wire protocol passed");
} finally {
  resetBinaryUpdaterStateForTests();
  resetAntigravityCatalogForTests();
  restoreEnv();
  rmSync(tempAgentDir, { recursive: true, force: true });
}
