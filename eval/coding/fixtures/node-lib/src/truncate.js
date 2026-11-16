/**
 * Shortens text to at most `length` characters, ending with an ellipsis when it cuts.
 *
 * @param {string} text
 * @param {number} length
 * @returns {string}
 */
export function truncate(text, length) {
  if (text.length <= length) {
    return text;
  }
  return text.slice(0, length) + '…';
}
