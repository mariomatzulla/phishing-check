/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

/*
 * Phishing-Check: background script
 *
 * - checks every new mail and tags suspicious ones with "Phishing-Verdacht"
 *   (optionally also marks them as junk)
 * - answers the message display script, which shows the reasons above the mail
 * - adds "Ordner mit Phishing-Check prüfen" to the context menu of folders
 */
'use strict';

const TAG_KEY = 'phishingcheck';
const TAG_NAME = 'Phishing-Verdacht';
const TAG_COLOR = '#C0392B';

const DEFAULT_SETTINGS = {
  threshold: 5,
  markJunk: false,
  trustedDomains: [],
};

async function getSettings() {
  const stored = await messenger.storage.local.get(DEFAULT_SETTINGS);
  return Object.assign({}, DEFAULT_SETTINGS, stored);
}

/* ------------------------------------------------------------------- tags */

async function ensureTag() {
  const tagsApi = messenger.messages.tags;
  const tags = tagsApi ? await tagsApi.list() : await messenger.messages.listTags();
  if (!tags.some((tag) => tag.key === TAG_KEY)) {
    if (tagsApi) {
      await tagsApi.create(TAG_KEY, TAG_NAME, TAG_COLOR);
    } else {
      await messenger.messages.createTag(TAG_KEY, TAG_NAME, TAG_COLOR);
    }
  }
}

/* --------------------------------------------------------------- analysis */

/** Collects everything the rules need from Thunderbird. */
async function normalizeMail(messageHeader) {
  const full = await messenger.messages.getFull(messageHeader.id);
  const headers = full.headers || {};
  let html = '';
  let text = '';
  try {
    for (const part of await messenger.messages.listInlineTextParts(messageHeader.id)) {
      if (part.contentType === 'text/html') {
        html += part.content;
      } else {
        text += part.content;
      }
    }
  } catch (error) {
    console.warn('Phishing-Check: Text der Mail nicht lesbar', error);
  }
  let attachments = [];
  try {
    attachments = await messenger.messages.listAttachments(messageHeader.id);
  } catch (error) {
    console.warn('Phishing-Check: Anhänge nicht lesbar', error);
  }
  return {
    from: (headers.from && headers.from[0]) || messageHeader.author || '',
    replyTo: (headers['reply-to'] && headers['reply-to'][0]) || '',
    to: (headers.to || []).concat(headers.cc || []).join(', ') || (messageHeader.recipients || []).join(', '),
    subject: messageHeader.subject || '',
    headers,
    html,
    text,
    attachments: attachments.map((attachment) => ({ name: attachment.name || '', contentType: attachment.contentType || '' })),
  };
}

async function analyzeMessage(messageHeader) {
  const settings = await getSettings();
  const mail = await normalizeMail(messageHeader);
  return PhishingRules.analyze(mail, settings);
}

/** Tags the message if it is suspicious. Returns the analysis. */
async function checkMessage(messageHeader, allowJunk) {
  const result = await analyzeMessage(messageHeader);
  if (result.level === 'phishing') {
    const settings = await getSettings();
    const update = { tags: Array.from(new Set([...(messageHeader.tags || []), TAG_KEY])) };
    if (allowJunk && settings.markJunk) {
      update.junk = true;
    }
    await messenger.messages.update(messageHeader.id, update);
  }
  return result;
}

/** Runs over all pages of a message list. */
async function forEachMessage(page, callback) {
  let current = page;
  while (current) {
    for (const message of current.messages) {
      try {
        await callback(message);
      } catch (error) {
        console.error('Phishing-Check: Mail ' + message.id + ' konnte nicht geprüft werden', error);
      }
    }
    current = current.id ? await messenger.messages.continueList(current.id) : null;
  }
}

/* ----------------------------------------------------------------- events */

messenger.messages.onNewMailReceived.addListener(async (folder, messageList) => {
  await forEachMessage(messageList, (message) => checkMessage(message, true));
});

messenger.runtime.onMessage.addListener((request, sender) => {
  if (request && request.type === 'analyze-displayed' && sender.tab) {
    return messenger.messageDisplay.getDisplayedMessage(sender.tab.id)
      .then((message) => (message ? analyzeMessage(message) : null));
  }
  return false;
});

messenger.menus.create({
  id: 'phishing-check-folder',
  title: 'Ordner mit Phishing-Check prüfen',
  contexts: ['folder_pane'],
});

messenger.menus.onClicked.addListener(async (info) => {
  if (info.menuItemId !== 'phishing-check-folder') {
    return;
  }
  const folder = (info.selectedFolders && info.selectedFolders[0]) || info.selectedFolder;
  if (!folder) {
    return;
  }
  let checked = 0;
  let suspicious = 0;
  await forEachMessage(await messenger.messages.list(folder.id || folder), async (message) => {
    checked++;
    const result = await checkMessage(message, false);
    if (result.level === 'phishing') {
      suspicious++;
    }
  });
  console.info('Phishing-Check: ' + checked + ' Mails geprüft, ' + suspicious + ' als Phishing-Verdacht markiert');
});

/* ---------------------------------------------------------------- startup */

ensureTag().catch((error) => console.error('Phishing-Check: Schlagwort konnte nicht angelegt werden', error));
messenger.messageDisplayScripts.register({
  js: [{ file: 'display/display.js' }],
  css: [{ file: 'display/display.css' }],
});
