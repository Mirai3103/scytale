// Mirrors Go's internal/testleak: random secret markers are planted in every
// end-to-end test and must never appear raw, URL-encoded or base64-encoded in
// any surface a User or operator can see.

export type LeakMarkers = {
  password: string;
  token: string;
  key: string;
};

function randomHex(size: number): string {
  const bytes = new Uint8Array(size);
  crypto.getRandomValues(bytes);
  let out = "";
  for (const byte of bytes) {
    out += byte.toString(16).padStart(2, "0");
  }
  return out;
}

/** Fresh markers for one test; the password contains URL-encoding characters. */
export function newLeakMarkers(): LeakMarkers {
  return {
    password: `pw-${randomHex(12)} /+=`,
    token: `tok-${randomHex(16)}`,
    key: `key-${randomHex(16)}`,
  };
}

type Fragment = { encoding: string; text: string };
type MarkerForm = { kind: string; encoding: string; text: string };

// base64Fragments returns the base64 characters that stay the same regardless
// of how many bytes precede or follow the marker in an encoded stream. It
// covers all three byte alignments and both the standard and URL alphabets.
function base64Fragments(value: string): Fragment[] {
  const raw = Buffer.from(value, "utf8");
  const fragments: Fragment[] = [];
  const seen = new Set<string>();
  const add = (encoding: string, text: string) => {
    const trimmed = text.replace(/=+$/, "");
    if (trimmed.length === 0) return;
    const key = `${encoding}\0${trimmed}`;
    if (seen.has(key)) return;
    seen.add(key);
    fragments.push({ encoding, text: trimmed });
  };
  const alphabets = [
    { name: "base64", encoding: "base64" },
    { name: "base64 URL", encoding: "base64url" },
  ] as const;
  for (const alphabet of alphabets) {
    for (let offset = 0; offset < 3; offset += 1) {
      const data = new Uint8Array(offset + raw.length);
      data.set(raw, offset);
      const encoded = Buffer.from(data).toString(alphabet.encoding);
      const first = Math.floor((8 * offset + 5) / 6);
      let last = Math.floor((8 * offset + 8 * raw.length - 6) / 6);
      if (last >= encoded.length) {
        last = encoded.length - 1;
      }
      if (last < first) {
        continue;
      }
      add(alphabet.name, encoded.slice(first, last + 1));
    }
  }
  return fragments;
}

function isHex(char: string | undefined): boolean {
  return char !== undefined && /[0-9a-fA-F]/.test(char);
}

function hexValue(char: string): number {
  const code = char.charCodeAt(0);
  if (code >= 48 && code <= 57) return code - 48;
  if (code >= 97 && code <= 102) return code - 97 + 10;
  return code - 65 + 10;
}

// percentDecode decodes %XX escapes without failing on stray percent signs.
// When plusIsSpace is true it also turns + into a space, matching form and
// query encoding.
function percentDecode(text: string, plusIsSpace: boolean): string {
  if (!/[%+]/.test(text)) return text;
  let out = "";
  for (let i = 0; i < text.length; i += 1) {
    const char = text[i];
    if (char === "%" && i + 2 < text.length && isHex(text[i + 1]) && isHex(text[i + 2])) {
      out += String.fromCharCode((hexValue(text[i + 1] ?? "") << 4) | hexValue(text[i + 2] ?? ""));
      i += 2;
    } else if (char === "+" && plusIsSpace) {
      out += " ";
    } else {
      out += char ?? "";
    }
  }
  return out;
}

/**
 * Find returns a description of the first marker form found in text, or an
 * empty string when text is clean. It searches text directly and after URL
 * percent-decoding (form and path rules, including a second decoding pass).
 * The description names the marker kind and encoding, never the marker value.
 */
export function findMarker(text: string, markers: LeakMarkers): string {
  const forms: MarkerForm[] = [];
  const add = (kind: string, encoding: string, value: string) => {
    if (value === "") return;
    if (forms.some((form) => form.kind === kind && form.text === value)) return;
    forms.push({ kind, encoding, text: value });
  };
  const labeled: [string, string][] = [
    ["password", markers.password],
    ["token", markers.token],
    ["key", markers.key],
  ];
  for (const [kind, value] of labeled) {
    add(kind, "raw", value);
    for (const fragment of base64Fragments(value)) {
      add(kind, fragment.encoding, fragment.text);
    }
  }
  const findDirect = (candidate: string) => forms.find((form) => candidate.includes(form.text));
  const direct = findDirect(text);
  if (direct) {
    return `${direct.kind} marker (${direct.encoding})`;
  }
  const decodings = [
    { name: "URL-decoded", plusIsSpace: true },
    { name: "path-decoded", plusIsSpace: false },
  ];
  for (const decoding of decodings) {
    let current = text;
    for (let pass = 0; pass < 2; pass += 1) {
      const decoded = percentDecode(current, decoding.plusIsSpace);
      if (decoded === current) break;
      const hit = findDirect(decoded);
      if (hit) {
        return `${hit.kind} marker (${hit.encoding}, ${decoding.name})`;
      }
      current = decoded;
    }
  }
  return "";
}
