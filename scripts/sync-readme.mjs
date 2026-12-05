#!/usr/bin/env node
// Copies the root README into packages/react-native/README.md (the npm page),
// rewriting relative links to absolute GitHub URLs because docs/, SECURITY.md
// and LICENSE are not shipped inside the package. Also copies the root LICENSE
// into each package, since npm only ships a LICENSE that sits in the package.
//
//   node scripts/sync-readme.mjs          write the package copies
//   node scripts/sync-readme.mjs --check  exit 1 if it is out of date (CI)
import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const REPO = 'https://github.com/olukayode-oluseyi/secure-signing';
const root = new URL('..', import.meta.url);
const source = readFileSync(new URL('README.md', root), 'utf8');
const targetUrl = new URL('packages/react-native/README.md', root);

const isDirectory = (path) => path.startsWith('packages/') || path === 'example' || path.startsWith('example/');
const output = source.replace(/\]\(([^)\s]+)\)/g, (match, link) => {
  if (/^(https?:|mailto:|#)/.test(link)) return match;
  return `](${REPO}/${isDirectory(link) ? 'tree' : 'blob'}/main/${link})`;
});

const license = readFileSync(new URL('LICENSE', root), 'utf8');
const files = [
  [targetUrl, output],
  [new URL('packages/react-native/LICENSE', root), license],
  [new URL('packages/server/LICENSE', root), license],
];

if (process.argv.includes('--check')) {
  let stale = false;
  for (const [url, content] of files) {
    let current = null;
    try {
      current = readFileSync(url, 'utf8');
    } catch {}
    if (current !== content) {
      console.error(`${fileURLToPath(url)} is out of date: run node scripts/sync-readme.mjs`);
      stale = true;
    }
  }
  if (stale) process.exit(1);
} else {
  for (const [url, content] of files) writeFileSync(url, content);
}
