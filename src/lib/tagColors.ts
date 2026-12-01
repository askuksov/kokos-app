export interface TagColorPreset {
  /** Also the suffix of the preset's name key, `tags.color.<id>`. */
  id: string;
  hex: string;
}

export const TAG_COLORS: TagColorPreset[] = [
  { id: "red", hex: "#E5484D" },
  { id: "orange", hex: "#F76B15" },
  { id: "amber", hex: "#FFB224" },
  { id: "yellow", hex: "#F5D90A" },
  { id: "lime", hex: "#99D52A" },
  { id: "green", hex: "#30A46C" },
  { id: "emerald", hex: "#3CB179" },
  { id: "teal", hex: "#12A594" },
  { id: "cyan", hex: "#05A2C2" },
  { id: "sky", hex: "#2EA6D6" },
  { id: "blue", hex: "#4D8FD6" },
  { id: "indigo", hex: "#5B5BD6" },
  { id: "violet", hex: "#7C66DC" },
  { id: "purple", hex: "#8E4EC6" },
  { id: "pink", hex: "#D6409F" },
  { id: "rose", hex: "#E54666" },
];

const HEX = /^#[0-9a-fA-F]{6}$/;

/** A tag dot's color: its stored hex, or a neutral fallback token.
 * Falls back to `--text-3`, the dimmest of the three text tones defined in
 * tokens.css for both themes. The fallback must be a defined token: consumers
 * (e.g. Sidebar.tsx's tag list) use this value as a raw background, so an
 * undefined variable would leave an uncolored tag's `.kv-tag-dot` with no
 * fill. */
export function tagColor(color: string | null): string {
  return color && HEX.test(color) ? color : "var(--text-3)";
}
