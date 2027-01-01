import { describe, expect, it } from "vitest";
import { findMarker, newLeakMarkers } from "./leak";

function encodeURIComponentLike(value: string): string {
  return value
    .replaceAll(" ", "%20")
    .replaceAll("/", "%2F")
    .replaceAll("+", "%2B")
    .replaceAll("=", "%3D");
}

describe("leak marker checker", () => {
  it("finds independently built encodings of every marker", () => {
    const markers = newLeakMarkers();
    const encodeURIComponentValue = encodeURIComponentLike(markers.password);
    const samples: [string, string][] = [
      ["raw password", markers.password],
      ["raw token", markers.token],
      ["raw key", markers.key],
      ["base64 user:password", Buffer.from(`user:${markers.password}`).toString("base64")],
      ["base64 Bearer token", Buffer.from(`Bearer ${markers.token}`).toString("base64")],
      [
        "base64 URL key+trailing",
        Buffer.from(`${markers.key}trailing bytes`).toString("base64url"),
      ],
      ["base64 password+suffix", Buffer.from(`${markers.password}and more`).toString("base64")],
      ["base64 prefix1+password", Buffer.from(`x${markers.password}`).toString("base64")],
      ["base64 prefix2+password", Buffer.from(`xy${markers.password}`).toString("base64")],
      ["url.URL path", `/${encodeURIComponentValue}`],
      ["query escape", encodeURIComponentValue.replaceAll("%20", "+")],
      ["encodeURIComponent", encodeURIComponent(markers.password)],
      ["lowercase percent", encodeURIComponent(markers.password).toLowerCase()],
      ["double encodeURIComponent", encodeURIComponent(encodeURIComponent(markers.password))],
    ];
    for (const [name, sample] of samples) {
      expect(findMarker(`prefix ${sample} suffix`, markers), name).not.toBe("");
    }

    const jsonBody = JSON.stringify({ value: markers.token });
    expect(findMarker(jsonBody, markers)).not.toBe("");
    expect(findMarker("a clean string", markers)).toBe("");
  });

  it("names the marker kind and encoding without echoing the value", () => {
    const markers = newLeakMarkers();
    const hit = findMarker(`token=${markers.token}`, markers);
    expect(hit).toBe("token marker (raw)");
    expect(hit).not.toContain(markers.token);
  });

  it("accepts clean text", () => {
    const markers = newLeakMarkers();
    expect(findMarker("clean", markers)).toBe("");
    expect(findMarker("also clean", markers)).toBe("");
  });
});
