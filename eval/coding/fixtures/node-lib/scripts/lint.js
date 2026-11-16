// Fails when a source file has trailing whitespace or a leftover console.log.
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

let problems = 0;
for (const name of readdirSync('src')) {
  const lines = readFileSync(join('src', name), 'utf8').split('\n');
  lines.forEach((line, index) => {
    if (/\s+$/.test(line)) {
      console.error(`src/${name}:${index + 1}: trailing whitespace`);
      problems += 1;
    }
    if (line.includes('console.log')) {
      console.error(`src/${name}:${index + 1}: console.log`);
      problems += 1;
    }
  });
}
process.exit(problems === 0 ? 0 : 1);
