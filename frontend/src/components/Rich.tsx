import { Fragment } from "react";

/** Render `backticked` spans from engine text as inline <code>, everything else as plain text. */
export function Rich({ text }: { text: string }) {
  const parts = text.split("`");
  return (
    <>
      {parts.map((p, i) =>
        i % 2 === 1 ? <code key={i} className="inline-code">{p}</code> : <Fragment key={i}>{p}</Fragment>
      )}
    </>
  );
}
