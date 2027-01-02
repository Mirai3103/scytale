// Sample that must fail the feature-boundaries rule: a dynamic import whose
// specifier is not a string literal cannot be checked or loaded statically.
export async function sample(name: string): Promise<unknown> {
  return import(`./${name}`);
}
