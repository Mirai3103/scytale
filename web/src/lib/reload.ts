// Wrapped so tests can observe that a reload only happens on an explicit click.
export function reloadPage(): void {
  window.location.reload();
}
