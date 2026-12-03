/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

/*
 * Phishing-Check: shows the result of the rules above the displayed mail.
 */
(async () => {
  'use strict';
  const result = await browser.runtime.sendMessage({ type: 'analyze-displayed' });
  if (!result || result.level === 'ok' || document.getElementById('phishing-check-banner')) {
    return;
  }
  const banner = document.createElement('div');
  banner.id = 'phishing-check-banner';
  banner.className = 'phishing-check-' + result.level;

  const title = document.createElement('strong');
  title.textContent = result.level === 'phishing'
    ? 'Vorsicht: Diese Mail ist wahrscheinlich Phishing oder Spam'
    : 'Achtung: Diese Mail hat verdächtige Merkmale';
  banner.appendChild(title);

  const list = document.createElement('ul');
  for (const finding of result.findings) {
    const item = document.createElement('li');
    item.textContent = finding.text;
    list.appendChild(item);
  }
  banner.appendChild(list);

  const hint = document.createElement('small');
  hint.textContent = 'Links nicht anklicken und keine Anhänge öffnen, solange du dir nicht sicher bist. (Punkte: ' + result.score + ')';
  banner.appendChild(hint);

  document.body.insertBefore(banner, document.body.firstChild);
})();
