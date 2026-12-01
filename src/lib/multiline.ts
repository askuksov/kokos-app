import { useState } from "react";

const LINE_BREAK = /[\r\n]/;

/**
 * Whether a value needs a textarea: an `<input>` drops line breaks on the
 * first edit. Once true it stays true, so removing the last line break while
 * typing does not swap the control under the caret.
 */
export function useMultiline(value: string): boolean {
  const [multiline, setMultiline] = useState(() => LINE_BREAK.test(value));
  if (!multiline && LINE_BREAK.test(value)) {
    setMultiline(true);
    return true;
  }
  return multiline;
}

/**
 * What a textarea shows for `value`. It reports every line break as "\n";
 * handing it "\r\n" would look like a change on each render. The stored
 * value keeps its own line breaks until the user edits it.
 */
export function textareaValue(value: string): string {
  return value.replace(/\r\n?/g, "\n");
}
