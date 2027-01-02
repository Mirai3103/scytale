// Sample that must fail the no-dangerously-set-inner-html rule: the prop is in
// a createElement props object instead of a JSX attribute.
import { createElement } from "react";

export function sample() {
  return createElement("div", { dangerouslySetInnerHTML: { __html: "<b>sample</b>" } });
}
