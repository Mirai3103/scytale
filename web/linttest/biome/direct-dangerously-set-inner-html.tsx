// Biome sample: a direct dangerouslySetInnerHTML attribute must be rejected by
// noDangerouslySetInnerHtml.
export function Sample() {
  return <div dangerouslySetInnerHTML={{ __html: "<b>sample</b>" }} />;
}
