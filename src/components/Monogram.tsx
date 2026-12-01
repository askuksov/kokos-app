import { monogram } from "../lib/monogram";

/** The letter tile of an entry, `size` pixels square. */
export function Monogram({ title, size }: { title: string; size: number }) {
  const m = monogram(title);
  return (
    <div
      className="kv-monogram"
      style={{
        width: size,
        height: size,
        fontSize: size * 0.44,
        background: m.bg,
        borderRadius: "var(--radius-sm)",
      }}
    >
      {m.letter}
    </div>
  );
}
