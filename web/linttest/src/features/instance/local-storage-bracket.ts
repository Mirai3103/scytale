// Sample that must fail the local-storage-helper rule: bracket access to the
// storage global instead of src/lib/storage.ts.
export function sample(): string | null {
  return window["localStorage"].getItem("scytale.theme");
}
