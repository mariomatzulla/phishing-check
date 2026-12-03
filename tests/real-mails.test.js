/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

'use strict';

/*
 * Runs the rules over real mails, which are not part of the repository:
 *   Test-Emails/*.eml     must be detected as phishing
 *   Test-Emails/ok/*.eml  must not be detected as phishing
 */

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const rules = require('../rules.js');
const { readEml } = require('./eml.js');

const folder = path.join(__dirname, '..', 'Test-Emails');

function emlFiles(directory) {
  return fs.existsSync(directory) ? fs.readdirSync(directory).filter((name) => name.endsWith('.eml')) : [];
}

const spam = emlFiles(folder);
const ok = emlFiles(path.join(folder, 'ok'));

test('real mails', { skip: spam.length + ok.length === 0 ? 'no mails in Test-Emails/' : false }, async (t) => {
  for (const name of spam) {
    await t.test('spam: ' + name, () => {
      const result = rules.analyze(readEml(path.join(folder, name)));
      assert.equal(result.level, 'phishing', 'score ' + result.score + ': ' + result.findings.map((finding) => finding.id).join(', '));
    });
  }
  for (const name of ok) {
    await t.test('ok: ' + name, () => {
      const result = rules.analyze(readEml(path.join(folder, 'ok', name)));
      assert.notEqual(result.level, 'phishing', 'score ' + result.score + ': ' + result.findings.map((finding) => finding.id + ' (' + finding.text + ')').join(', '));
    });
  }
});
