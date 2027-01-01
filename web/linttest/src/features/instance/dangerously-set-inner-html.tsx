// Sample that must fail the no-dangerously-set-inner-html rule.
export function Sample() {
  return <div dangerouslySetInnerHTML={{ __html: "<b>sample</b>" }} />;
}
