// What the window is like, for components that draw differently by width.
//
// A list with a layout for phones and one for wider screens used to draw both and
// hide one with CSS, which doubles the work for every row. It asks here instead and
// draws one.

import { useSyncExternalStore } from "react";

/** Tailwind's `sm` breakpoint: below it the app is laid out for a phone. */
const WIDE = "(min-width: 40rem)";

const subscribe = (cb: () => void) => {
  const m = window.matchMedia(WIDE);
  m.addEventListener("change", cb);
  return () => m.removeEventListener("change", cb);
};

/** Whether the window is narrower than `sm`, where tables give way to stacked rows. */
export function useNarrow(): boolean {
  return useSyncExternalStore(
    subscribe,
    () => !window.matchMedia(WIDE).matches,
    () => false,
  );
}
