/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

'use strict';

const DEFAULTS = { threshold: 5, markJunk: false, trustedDomains: [] };
const threshold = document.getElementById('threshold');
const markJunk = document.getElementById('markJunk');
const trustedDomains = document.getElementById('trustedDomains');
const status = document.getElementById('status');

browser.storage.local.get(DEFAULTS).then((settings) => {
  threshold.value = settings.threshold;
  markJunk.checked = settings.markJunk;
  trustedDomains.value = settings.trustedDomains.join('\n');
});

document.getElementById('save').addEventListener('click', async () => {
  await browser.storage.local.set({
    threshold: Math.max(1, parseInt(threshold.value, 10) || DEFAULTS.threshold),
    markJunk: markJunk.checked,
    trustedDomains: trustedDomains.value.split(/\s+/).map((domain) => domain.trim().toLowerCase()).filter(Boolean),
  });
  status.textContent = 'Gespeichert';
  setTimeout(() => { status.textContent = ''; }, 2000);
});
