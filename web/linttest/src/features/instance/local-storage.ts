// Sample that must fail the local-storage-helper rule: direct storage access
// through window.localStorage instead of src/lib/storage.ts.
export function sample(): string | null {
  return window.localStorage.getItem("scytale.theme");
}
