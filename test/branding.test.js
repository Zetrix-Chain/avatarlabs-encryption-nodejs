'use strict';
// Guard: AvatarLabs sources must not contain stale legacy brand strings.
// Allowed leftovers: LICENSE (upstream copyright notice must stay), package-lock.json and the
// negative legacy-address vectors in test/address-avtr.test.js.
const fs = require('fs');
const path = require('path');
const { expect } = require('chai');

const ROOT = path.join(__dirname, '..');
const SKIP_DIRS = new Set(['node_modules', '.git']);
const SKIP_FILES = new Set(['LICENSE', 'package-lock.json', path.join('test', 'branding.test.js'),
  path.join('test', 'address-avtr.test.js')]);
const PATTERN = /zetrix|ztx|bubi/i;

function walk(dir, out) {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    if (e.isDirectory()) { if (!SKIP_DIRS.has(e.name)) walk(path.join(dir, e.name), out); continue; }
    out.push(path.join(dir, e.name));
  }
  return out;
}

describe('AvatarLabs branding', function () {
  it('has no Zetrix/ZTX/bubi text outside the allowed leftovers', function () {
    this.timeout(30000);
    const hits = [];
    for (const f of walk(ROOT, [])) {
      const rel = path.relative(ROOT, f);
      if (SKIP_FILES.has(rel) || /\.(png|jpe?g|gif|bin|wasm|ico)$/i.test(rel)) continue;
      fs.readFileSync(f, 'utf8').split(/\r?\n/).forEach((l, i) => {
        // The public GitHub organisation name is allowed in URLs.
        if (PATTERN.test(l.replace(/github\.com\/Zetrix-Chain\//g, ''))) hits.push(`${rel}:${i + 1}: ${l.trim().slice(0, 100)}`);
      });
    }
    expect(hits).to.deep.equal([]);
  });
});
