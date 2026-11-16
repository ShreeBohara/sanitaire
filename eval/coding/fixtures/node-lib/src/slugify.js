/**
 * Turns a title into a URL slug: "Hello, World!" becomes "hello-world".
 *
 * @param {string} text
 * @param {{ separator?: string }} [options]
 * @returns {string}
 */
export function slugify(text, { separator = '-' } = {}) {
  return text
    .toLowerCase()
    .trim()
    .replace(/[^a-z0-9]+/g, separator)
    .replace(new RegExp(`^${separator}|${separator}$`, 'g'), '');
}
