// Sample that must fail the no-dangerously-set-inner-html rule: the prop is
// spread from an object literal instead of written as a JSX attribute.
export function Sample() {
  return <div {...{ dangerouslySetInnerHTML: { __html: "<b>sample</b>" } }} />;
}
