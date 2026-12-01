/**
 * The `<svg>` shell every icon shares: a 24×24 grid drawn with round
 * `currentColor` strokes, hidden from assistive tech (the control around the
 * icon carries the name). Each screen keeps its own glyph paths and passes
 * them as children.
 */
export function IconSvg({
  size,
  strokeWidth = 1.7,
  className,
  style,
  filled,
  children,
}: {
  size: number;
  strokeWidth?: number;
  className?: string;
  style?: React.CSSProperties;
  filled?: boolean;
  children: React.ReactNode;
}) {
  return (
    <svg
      className={className}
      style={style}
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill={filled ? "currentColor" : "none"}
      stroke="currentColor"
      strokeWidth={strokeWidth}
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      {children}
    </svg>
  );
}
