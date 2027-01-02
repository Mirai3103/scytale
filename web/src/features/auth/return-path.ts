/**
 * Returns a return address only when it is a path inside Scytale. External
 * URLs, protocol-relative addresses, backslashes and control characters are
 * refused and fall back to "/".
 */
export function safeReturnPath(raw: string | undefined | null): string {
  if (typeof raw !== "string" || raw.length === 0 || raw.length > 2048) {
    return "/";
  }
  if (!raw.startsWith("/") || raw.startsWith("//") || raw.includes("\\")) {
    return "/";
  }
  for (let index = 0; index < raw.length; index += 1) {
    const code = raw.charCodeAt(index);
    if (code < 0x20 || code === 0x7f) {
      return "/";
    }
  }
  let parsed: URL;
  try {
    parsed = new URL(raw, "https://scytale.invalid");
  } catch {
    return "/";
  }
  if (parsed.origin !== "https://scytale.invalid") {
    return "/";
  }
  if (
    parsed.pathname.startsWith("//") ||
    parsed.pathname === "/login" ||
    parsed.pathname === "/login/"
  ) {
    return "/";
  }
  return `${parsed.pathname}${parsed.search}${parsed.hash}`;
}
