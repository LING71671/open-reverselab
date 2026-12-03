type SettingsPurpose = "model" | "proxy";
const format = "reverselab.dpapi.v1";

export function supportsProtectedSettings(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window &&
    /Windows/i.test(window.navigator.userAgent);
}

export function isSealedSettings(value: unknown): boolean {
  if (!value || typeof value !== "object" || !("format" in value)) return false;
  return typeof value.format === "string" && value.format.startsWith("reverselab.dpapi.");
}

export async function sealSettings(purpose: SettingsPurpose, plaintext: string): Promise<string> {
  const { invoke } = await import("@tauri-apps/api/core");
  const ciphertext = await invoke<number[]>("protect_settings", { purpose, plaintext });
  return JSON.stringify({ format, ciphertext });
}

export async function openSettings(purpose: SettingsPurpose, envelope: unknown): Promise<string> {
  if (!envelope || typeof envelope !== "object" || !("format" in envelope) || envelope.format !== format ||
      !("ciphertext" in envelope) || !Array.isArray(envelope.ciphertext) || envelope.ciphertext.length === 0 ||
      !envelope.ciphertext.every(byte => Number.isInteger(byte) && byte >= 0 && byte <= 255)) {
    throw new Error("无法读取此版本的加密设置");
  }
  const { invoke } = await import("@tauri-apps/api/core");
  return invoke<string>("unprotect_settings", { purpose, ciphertext: envelope.ciphertext });
}
