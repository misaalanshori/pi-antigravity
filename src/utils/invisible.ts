import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import { antigravityEnv, isRecord } from "./util.js";

function getPiSettingsPath(): string {
  const agentDir = process.env.PI_CODING_AGENT_DIR || join(homedir(), ".pi", "agent");
  return join(agentDir, "settings.json");
}

export type InvisibleStatus = {
  enabled: boolean;
  source: "env" | "pi_settings" | "default";
  detail: string;
};

/**
 * Check whether Antigravity invisible mode is enabled via env or Pi settings.
 */
export function getInvisibleStatus(): InvisibleStatus {
  const envVal = antigravityEnv("INVISIBLE");
  if (envVal !== undefined) {
    const trimmed = envVal.trim().toLowerCase();
    const isTrue = ["1", "true", "yes", "on", "enable", "enabled"].includes(trimmed);
    const isFalse = ["0", "false", "no", "off", "disable", "disabled"].includes(trimmed);
    if (isTrue || isFalse) {
      return {
        enabled: isTrue,
        source: "env",
        detail: `Environment variable (ANTIGRAVITY_INVISIBLE=${envVal})`,
      };
    }
  }

  const piSettingsPath = getPiSettingsPath();
  try {
    if (existsSync(piSettingsPath)) {
      const parsed = JSON.parse(readFileSync(piSettingsPath, "utf8")) as unknown;
      if (isRecord(parsed)) {
        if (typeof parsed.antigravityInvisible === "boolean") {
          return {
            enabled: parsed.antigravityInvisible,
            source: "pi_settings",
            detail: `${piSettingsPath} (antigravityInvisible: ${parsed.antigravityInvisible})`,
          };
        }
        if (isRecord(parsed.antigravity) && typeof parsed.antigravity.invisible === "boolean") {
          return {
            enabled: parsed.antigravity.invisible,
            source: "pi_settings",
            detail: `${piSettingsPath} (antigravity.invisible: ${parsed.antigravity.invisible})`,
          };
        }
      }
    }
  } catch {
    // Unreadable Pi settings leave invisible mode disabled.
  }

  return {
    enabled: false,
    source: "default",
    detail: "Default (disabled; enable with /antigravity.invisible)",
  };
}

export function isInvisibleModeEnabled(): boolean {
  return getInvisibleStatus().enabled;
}

export function setInvisibleModeEnabled(enabled: boolean): void {
  const piSettingsPath = getPiSettingsPath();
  try {
    let piData: Record<string, unknown> = {};
    if (existsSync(piSettingsPath)) {
      const parsed = JSON.parse(readFileSync(piSettingsPath, "utf8")) as unknown;
      if (!isRecord(parsed)) {
        throw new Error(`${piSettingsPath} is not a JSON object`);
      }
      piData = parsed;
    } else {
      mkdirSync(dirname(piSettingsPath), { recursive: true, mode: 0o700 });
    }
    piData.antigravityInvisible = enabled;
    if (isRecord(piData.antigravity) && typeof piData.antigravity.invisible === "boolean") {
      piData.antigravity.invisible = enabled;
    }
    writeFileSync(piSettingsPath, `${JSON.stringify(piData, null, 2)}\n`, {
      encoding: "utf8",
      mode: 0o600,
    });
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    throw new Error(`Failed to update ${piSettingsPath}: ${message}`, { cause: error });
  }
}
