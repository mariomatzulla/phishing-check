'use strict';

/* Packs the add-on into dist/phishing-check-<version>.xpi (needs the zip command). */

const { execFileSync } = require('node:child_process');
const fs = require('node:fs');

const version = JSON.parse(fs.readFileSync('manifest.json', 'utf8')).version;
const target = 'dist/phishing-check-' + version + '.xpi';
fs.mkdirSync('dist', { recursive: true });
fs.rmSync(target, { force: true });
execFileSync('zip', ['-qr', target, 'manifest.json', 'background.js', 'rules.js', 'display', 'options', 'icons', '-x', '*.DS_Store'], { stdio: 'inherit' });
console.log('Gebaut: ' + target);
