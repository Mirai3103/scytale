/** Shown for unknown URLs. The message is the same whether the page is missing or access is denied. */
export function NotFoundPage() {
  return (
    <section className="panel" aria-labelledby="not-found-title">
      <h1 id="not-found-title" className="page-title">
        Not found, or you don't have access
      </h1>
      <p className="panel-message">
        Check the address, or ask an Instance Admin for access to this Organization.
      </p>
    </section>
  );
}
