/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

'use strict';

/*
 * Minimal parser for .eml files, used by the tests to feed real mails into the rules.
 * Produces the same shape as normalizeMail() in background.js.
 */

const fs = require('node:fs');

function decodeWords(value) {
  return value.replace(/=\?([^?]+)\?([bq])\?([^?]*)\?=(\s+(?==\?))?/gi, (all, charset, encoding, text) => {
    const bytes = encoding.toLowerCase() === 'b'
      ? Buffer.from(text, 'base64')
      : Buffer.from(text.replace(/_/g, ' ').replace(/=([0-9a-f]{2})/gi, (m, hex) => String.fromCharCode(parseInt(hex, 16))), 'latin1');
    return decodeBytes(bytes, charset);
  });
}

function decodeBytes(bytes, charset) {
  try {
    return new TextDecoder(charset || 'utf-8').decode(bytes);
  } catch (error) {
    return new TextDecoder('utf-8').decode(bytes);
  }
}

function splitHeadersAndBody(raw) {
  const index = raw.search(/\r?\n\r?\n/);
  if (index === -1) {
    return [raw, ''];
  }
  return [raw.slice(0, index), raw.slice(index).replace(/^\r?\n\r?\n/, '')];
}

function parseHeaders(block) {
  const headers = {};
  for (const line of block.replace(/\r?\n[ \t]+/g, ' ').split(/\r?\n/)) {
    const colon = line.indexOf(':');
    if (colon > 0) {
      const name = line.slice(0, colon).trim().toLowerCase();
      (headers[name] = headers[name] || []).push(decodeWords(line.slice(colon + 1).trim()));
    }
  }
  return headers;
}

function parameter(header, name) {
  const match = String(header || '').match(new RegExp(name + '\\s*=\\s*(?:"([^"]*)"|([^;\\s]+))', 'i'));
  return match ? (match[1] ?? match[2]) : '';
}

function decodeBody(body, headers) {
  const encoding = String((headers['content-transfer-encoding'] || [''])[0]).toLowerCase();
  const charset = parameter((headers['content-type'] || [''])[0], 'charset') || 'utf-8';
  let bytes;
  if (encoding === 'base64') {
    bytes = Buffer.from(body.replace(/\s+/g, ''), 'base64');
  } else if (encoding === 'quoted-printable') {
    bytes = Buffer.from(body.replace(/=\r?\n/g, '').replace(/=([0-9a-f]{2})/gi, (m, hex) => String.fromCharCode(parseInt(hex, 16))), 'latin1');
  } else {
    bytes = Buffer.from(body, 'latin1');
  }
  return decodeBytes(bytes, charset);
}

function walk(raw, result) {
  const [headerBlock, body] = splitHeadersAndBody(raw);
  const headers = parseHeaders(headerBlock);
  const contentType = (headers['content-type'] || ['text/plain'])[0];
  const type = contentType.split(';')[0].trim().toLowerCase();
  const disposition = (headers['content-disposition'] || [''])[0];
  const filename = parameter(disposition, 'filename') || parameter(contentType, 'name');
  if (type.startsWith('multipart/')) {
    const boundary = parameter(contentType, 'boundary');
    const parts = body.split('--' + boundary);
    for (const part of parts.slice(1)) {
      if (part.startsWith('--')) {
        break;
      }
      walk(part.replace(/^\r?\n/, ''), result);
    }
  } else if (filename || /^attachment/i.test(disposition)) {
    result.attachments.push({ name: filename, contentType: type });
  } else if (type === 'text/html') {
    result.html += decodeBody(body, headers);
  } else if (type === 'text/plain') {
    result.text += decodeBody(body, headers);
  }
  return headers;
}

/** Reads an .eml file into the mail object analyzed by the rules. */
function readEml(file) {
  const raw = fs.readFileSync(file).toString('latin1');
  const result = { html: '', text: '', attachments: [] };
  const headers = walk(raw, result);
  return {
    from: (headers.from || [''])[0],
    replyTo: (headers['reply-to'] || [''])[0],
    to: (headers.to || []).join(', '),
    subject: (headers.subject || [''])[0],
    headers,
    html: result.html,
    text: result.text,
    attachments: result.attachments,
  };
}

module.exports = { readEml };
