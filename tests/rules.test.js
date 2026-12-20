/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const rules = require('../rules.js');

const ids = (result) => result.findings.map((finding) => finding.id);

const legitimate = {
  from: 'PayPal <service@paypal.de>',
  subject: 'Ihre Zahlung an Shop GmbH',
  headers: { 'authentication-results': ['mx.example.com; spf=pass smtp.mailfrom=paypal.de; dkim=pass header.d=paypal.de; dmarc=pass'] },
  html: '<p>Hallo,</p><a href="https://www.paypal.com/myaccount">www.paypal.com</a>',
  attachments: [],
};

test('legitimate mail stays unflagged', () => {
  const result = rules.analyze(legitimate);
  assert.equal(result.score, 0);
  assert.equal(result.level, 'ok');
});

test('typical phishing mail is detected', () => {
  const result = rules.analyze({
    from: '"PayPal Service" <noreply@konto-hilfe24.net>',
    replyTo: 'support@gmail.com',
    subject: 'Ihr Konto wurde gesperrt',
    headers: { 'authentication-results': ['mx.example.com; spf=softfail; dkim=none; dmarc=fail'] },
    html: 'Bitte bestätigen Sie Ihre Identität innerhalb von 24 Stunden: <a href="http://185.12.4.9/login">https://www.paypal.de/login</a>',
    attachments: [],
  });
  assert.deepEqual(ids(result).sort(), ['brand-name', 'dmarc', 'link-ip', 'link-mismatch', 'pressure', 'reply-to-freemail', 'spf'].sort());
  assert.equal(result.level, 'phishing');
});

test('only the first Authentication-Results header is used', () => {
  const auth = rules.authenticationResults({ 'authentication-results': ['mx; dmarc=pass', 'fake; dmarc=fail'] });
  assert.equal(auth.dmarc, 'pass');
});

test('address in the display name that differs from the sender', () => {
  const result = rules.analyze({ from: '"service@sparkasse.de" <x@mailer.ru>' });
  assert.ok(ids(result).includes('display-name-address'));
});

test('brand name inside a foreign domain', () => {
  assert.ok(ids(rules.analyze({ from: 'Kundenservice <info@dhl-paketverfolgung.info>' })).includes('brand-domain'));
  assert.deepEqual(ids(rules.analyze({ from: 'Marketing <news@shop.de>' })), [], '"ing" in Marketing is no brand');
  assert.deepEqual(ids(rules.analyze({ from: 'Amazon.de <versandbestaetigung@amazon.de>' })), []);
});

test('punycode sender and links, shorteners', () => {
  const result = rules.analyze({
    from: 'Bank <info@xn--sparkase-9za.de>',
    html: '<a href="https://xn--pypal-4ve.com/">Login</a> <a href=\'https://bit.ly/abc\'>hier</a>',
  });
  assert.deepEqual(ids(result).sort(), ['link-punycode', 'link-shortener', 'punycode-sender']);
});

test('link text without scheme is compared with the target', () => {
  const result = rules.analyze({ from: 'a@b.de', html: '<a href="https://evil.example/x">www.sparkasse.de</a>' });
  assert.ok(ids(result).includes('link-mismatch'));
  const same = rules.analyze({ from: 'a@b.de', html: '<a href="https://login.sparkasse.de/x">www.sparkasse.de</a>' });
  assert.ok(!ids(same).includes('link-mismatch'));
});

test('dangerous, double and archive attachments', () => {
  const result = rules.analyze({
    from: 'a@b.de',
    attachments: [{ name: 'Rechnung.pdf.exe' }, { name: 'Zahlung.html' }, { name: 'Belege.zip' }, { name: 'Angebot.pdf' }],
  });
  assert.deepEqual(ids(result), ['attachment-double', 'attachment-dangerous', 'attachment-archive']);
});

test('pressure phrases add at most three points', () => {
  const result = rules.analyze({
    from: 'a@b.de',
    subject: 'Letzte Mahnung',
    text: 'Ihr Konto wurde gesperrt. Ungewöhnliche Aktivität. Innerhalb von 24 Stunden. Daten aktualisieren.',
  });
  assert.equal(result.findings[0].score, 3);
});

test('trusted domains are not checked', () => {
  const result = rules.analyze({ from: 'PayPal <x@mail.matzulla.de>' }, { trustedDomains: ['matzulla.de'] });
  assert.equal(result.trusted, true);
  assert.equal(result.score, 0);
});

test('warning level starts at half the threshold', () => {
  const result = rules.analyze({ from: 'a@b.de', replyTo: 'c@d.de', html: '<a href="https://bit.ly/x">x</a>' }, { threshold: 6 });
  assert.equal(result.score, 3);
  assert.equal(result.level, 'warning');
});

test('helpers', () => {
  assert.deepEqual(rules.parseAddress('Max <MAX@Example.com>'), { name: 'Max', address: 'max@example.com' });
  assert.deepEqual(rules.parseAddress('max@example.com'), { name: '', address: 'max@example.com' });
  assert.equal(rules.baseDomain('www.login.paypal.co.uk'), 'paypal.co.uk');
  assert.equal(rules.hostOf('https://user@Shop.DE:443/x'), 'shop.de');
  assert.equal(rules.hostOf('mailto:a@b.de'), '');
});

/* ------------------------------------------------ patterns of real spam mails */

test('brand in the display name, sent from another domain (MediaMarkt prize draw)', () => {
  const result = rules.analyze({
    from: 'Ihr MediaMarkt-Vorteil <mediamarkt-abc@pls-company.example>',
    to: 'info@example.org',
    subject: '750 € für Technik & Haushalt?',
    text: 'MediaMarkt Verlosung – 750 € Guthaben gewinnen info@example.org, es gibt Neuigkeiten aus unserem Gewinnspiel-Team.',
  });
  assert.deepEqual(ids(result), ['brand-name', 'recipient-address', 'spam-words']);
  assert.equal(result.level, 'phishing');
});

test('parcel service in the subject, German text from a Japanese domain, link to S3', () => {
  const result = rules.analyze({
    from: 'INFO <info@example.jp>',
    subject: 'Hermes: Ihr Paket konnte nicht zugestellt werden – 68241678',
    html: '<p>Laut Sendungsstatus konnte Ihre Sendung nicht zugestellt werden, da niemand an der Lieferadresse angetroffen wurde. Bitte prüfen Sie die Möglichkeiten.</p><a href="https://abc.s3.us-east-1.amazonaws.com/x.html">Sendungsverfolgung</a>',
  });
  assert.deepEqual(ids(result), ['brand-subject', 'foreign-domain', 'link-hosting', 'pressure']);
  assert.equal(result.level, 'phishing');
});

test('look-alike letters from other alphabets (Doctolib)', () => {
  const result = rules.analyze({
    from: 'Dосtо|іb Кundеnѕеrvісе <support@docmedicare.example>',
    subject: 'Веѕtätіgυng аυѕѕtеһеnԁ: Іһr Еrѕtе-Ніlfе-Ѕеt lіеgt bеrеіt',
    html: '<a href="https://docto-x.a.run.app/click/1">Jetzt bestätigen</a>',
  });
  assert.deepEqual(ids(result), ['brand-name', 'mixed-script', 'link-hosting']);
  assert.equal(rules.fold('DoctoIib'), rules.fold('Doctolib'));
});

test('local part of the address as name in the subject, spam topic, share.google link', () => {
  const result = rules.analyze({
    from: 'Apotheke <verkauf@actions.example.com>',
    to: 'mario <mario@example.org>',
    subject: 'Status-Update: E-Rezept wartet, mario',
    html: 'Medizinische Unterstützung für Ihre Manneskraft und Potenz <a href="https://share.google/abc">Jetzt bestellen</a>',
  });
  assert.deepEqual(ids(result), ['recipient-name', 'link-hosting', 'spam-words']);
  assert.equal(result.level, 'phishing');
});

test('forwarded "invoice" with HTML attachment from an unverifiable foreign domain', () => {
  const result = rules.analyze({
    from: 'no-reply@example.com.br',
    subject: 'WG: Rechnung VR99+212356',
    headers: { 'authentication-results': ['mx.example.org; dmarc=none; spf=none smtp.mailfrom=example.com.br'] },
    text: 'Hallo Julia, anbei leite ich Dir die Rechnung weiter, die nicht zustellbar gewesen und bis heute auch noch nicht bezahlt sei.',
    attachments: [{ name: '143068_VR99+212356.html' }],
  });
  assert.deepEqual(ids(result), ['no-auth', 'foreign-domain', 'attachment-dangerous']);
  assert.equal(result.level, 'phishing');
});

test('results of later headers from the own server are merged (Plesk adds two)', () => {
  const auth = rules.authenticationResults({
    'authentication-results': [
      'mx.example.org (amavis); dkim=pass header.d=example.com',
      'mx.example.org; dmarc=fail header.from=example.com; spf=softfail',
      'attacker.example; dmarc=pass',
    ],
  });
  assert.deepEqual(auth, { spf: 'softfail', dkim: 'pass', dmarc: 'fail' });
});

/* ---------------------------------------------------- legitimate mails stay ok */

test('legitimate newsletters and mails are not flagged', () => {
  const mails = [
    { from: 'Hermes <noreply@myhermes.de>', subject: 'Hermes: Ihr Paket kommt heute', text: 'Ihr Paket wird heute zwischen 10 und 14 Uhr zugestellt.' },
    { from: 'Shop GmbH <news@shop.example.com>', to: 'mario@example.org', subject: 'Mario, unser Gewinnspiel startet', text: 'Hallo Mario, bei unserem Gewinnspiel verlosen wir tolle Preise. ' + 'Neue Angebote der Woche. '.repeat(20) + 'Diese Mail wurde an mario@example.org gesendet.' },
    { from: 'Dipl.-Ing. Hans Müller <hans@mueller-planung.de>', subject: 'Angebot Marketing', text: 'Anbei das Angebot für die Planung.' },
    { from: 'ING <info@ing.de>', subject: 'Ihr Kontoauszug ist da' },
    { from: 'Kollege <kollege@firma.de>', subject: 'Google-Bewertungen für Microsoft Teams', text: 'Wir sollten uns die Bewertungen ansehen.' },
  ];
  for (const mail of mails) {
    const result = rules.analyze(mail);
    assert.equal(result.level, 'ok', mail.subject + ': ' + ids(result).join(', '));
  }
});

test('advance fee scam: company sender, replies to a free mail address, no visible recipient', () => {
  const result = rules.analyze({
    from: 'Spiros Latsis <test@company.example>',
    replyTo: 'Spiros Latsis <someone@gmail.com>',
    subject: 'SPENDE',
    headers: { from: ['Spiros Latsis <test@company.example>'], 'authentication-results': ['mx.example.org; dmarc=pass; dkim=pass; spf=pass'] },
    text: 'Ich plane ein gemeinnütziges Projekt in Deutschland. Sie müssen kein eigenes Geld beisteuern, da ich das Projekt mit 2 Millionen Euro finanziere.',
  });
  assert.deepEqual(ids(result), ['reply-to-freemail', 'no-recipient', 'spam-words']);
  assert.equal(result.level, 'phishing');
});

test('lower case local part as salutation in the text', () => {
  const result = rules.analyze({ from: 'Apotheke <a@shop.example>', to: 'mario@example.org', text: 'Guten Abend mario, mario, ist es Zeit?' });
  assert.deepEqual(ids(result), ['recipient-name']);
  const generic = rules.analyze({ from: 'a@shop.example', to: 'info@example.org', subject: 'Neue info', text: 'Weitere info, siehe unten.' });
  assert.deepEqual(ids(generic), []);
});

test('the recipient address alone is no salutation (Google security mails show the account)', () => {
  const result = rules.analyze({ from: 'Google <no-reply@google.com>', to: 'mario@example.org', text: 'Google-Logo mario@example.org Hallo Mario, wir aktualisieren unsere Bedingungen.' });
  assert.deepEqual(ids(result), []);
});

test('links between domains of the same brand are fine (paypal.de -> news.paypal.com)', () => {
  const result = rules.analyze({ from: 'PayPal <noreply@news.paypal.com>', html: '<a href="https://data.news.paypal.com/click?x=1">www.paypal.de/phishing</a>' });
  assert.deepEqual(ids(result), []);
});

test('GitHub notifications: version numbers are no domains, project names are no salutation', () => {
  const result = rules.analyze({
    from: '"dependabot[bot]" <notifications@github.com>',
    to: 'mariomatzulla/cal <cal@noreply.github.com>',
    subject: '[mariomatzulla/cal] Update typo3/coding-standards requirement from ^0.8 to ^0.9',
    html: '<a href="https://github.com/TYPO3/coding-standards/releases/tag/v0.9.0">v0.9.0</a> <a href="https://github.com/x/README.md">README.md</a>',
  });
  assert.deepEqual(ids(result), []);
});

test('newsletter from a fresh domain: no unsubscribe header, address as recipient name', () => {
  const result = rules.analyze({
    from: 'Moderne Betriebslösungen <news@terj.example>',
    to: '"mario@example.org" <mario@example.org>',
    subject: 'Keine Kantine? So essen Ihre Mitarbeiter trotzdem warm',
    headers: { from: ['news@terj.example'], to: ['"mario@example.org" <mario@example.org>'] },
    html: '<a href="https://track.terj.example/subscriber/newsletter.php?r=1">ONLINEVIEW</a> … <a href="https://track.terj.example/x">Abmelden</a>',
  });
  assert.deepEqual(ids(result), ['mass-mail-no-unsubscribe', 'address-as-name']);
  assert.equal(result.level, 'phishing');
});

test('newsletters with unsubscribe header and named recipients stay ok', () => {
  const result = rules.analyze({
    from: 'PayPal <noreply@news.paypal.com>',
    to: 'Mario Matzulla <mario@example.org>',
    headers: { from: ['PayPal <noreply@news.paypal.com>'], to: ['Mario Matzulla <mario@example.org>'], 'list-unsubscribe': ['<https://paypal.com/unsub>'] },
    html: '<a href="https://www.paypal.com/x">Im Browser ansehen</a> <a href="https://www.paypal.com/u">Abmelden</a>',
  });
  assert.deepEqual(ids(result), []);
  const personal = rules.analyze({ from: 'a@firma.de', to: 'mario@example.org', headers: { from: ['a@firma.de'] }, text: 'Hast du den Newsletter vom Verein schon gelesen?' });
  assert.deepEqual(ids(personal), []);
});

test('brand only in the mail body: title or logo at the top', () => {
  const result = rules.analyze({
    from: 'Bonusgeschenkteam <mailer@123.hoster.example>',
    to: 'info@someone-else.example',
    subject: 'Ihre Meinung macht den Unterschied',
    headers: { from: ['mailer@123.hoster.example'], 'x-original-to': ['mario@example.org'], 'delivered-to': ['mario@example.org'] },
    html: '<html><head><title>Doctolib Medicare Kit</title></head><body><b>Doctolib</b> Erinnerung bez&uuml;glich Ihrer Pr&auml;mie <a href="https://dash.pinurl.to/x">FORDERE DEINEN PREIS AN</a></body></html>',
  });
  assert.deepEqual(ids(result).sort(), ['brand-body', 'link-shortener', 'other-recipient', 'spam-words'].sort());
  assert.equal(result.level, 'phishing');
});

test('brand further down in the text is no claim to be that brand', () => {
  const result = rules.analyze({
    from: 'Praxis Dr. Muster <info@praxis-muster.example>',
    html: '<p>Liebe Patientinnen und Patienten, unsere Sprechzeiten ändern sich ab Januar. Termine können Sie wie gewohnt telefonisch oder online über Doctolib buchen.</p>',
  });
  assert.deepEqual(ids(result), []);
});

test('mail addressed to somebody else: only for mails that are no mailing list', () => {
  const headers = { 'delivered-to': ['mario@example.org'] };
  assert.deepEqual(ids(rules.analyze({ from: 'a@firma.example', to: 'info@other.example', headers })), ['other-recipient']);
  assert.deepEqual(ids(rules.analyze({ from: 'a@firma.example', to: 'Mario <mario@example.org>', headers })), []);
  assert.deepEqual(ids(rules.analyze({ from: 'a@firma.example', to: 'liste@verein.example', headers: Object.assign({ 'list-id': ['<liste.verein.example>'] }, headers) })), []);
});

test('forwarded phishing: the sender of the original mail is judged', () => {
  const result = rules.analyze({
    from: 'Rainer <rainer@t-online.example>',
    to: 'Mario <mario@example.org>',
    subject: 'Fwd: ELS TE R – Ablage im ELS TE R-Portal',
    text: '\n-------- Weitergeleitete Nachricht --------\nBetreff: \tELS TE R – Ablage im ELS TE R-Portal –\nVorgangsinfo\nVon: \tPrüfd atenverwaltung EL STE R <someone770@hotmail.com>\nAn: \trainer@t-online.example\n\n\nGuten Tag,\nwir wend‏en uns an Sie, da in Ihrem ELS‏TE‏R-Po‏stfach eine Aufgabe liegt.',
    html: '<div class="moz-forward-container">-------- Weitergeleitete Nachricht -------- <a href="https://sear%63h.a%70p.go%6F.g%6C/Z25">Elektronisch bestätigen</a></div>',
  });
  assert.deepEqual(ids(result).sort(), ['forwarded-brand-name', 'hidden-characters', 'link-encoded', 'link-shortener'].sort());
  assert.equal(result.level, 'phishing');
});

test('forwarded genuine mail stays ok', () => {
  const result = rules.analyze({
    from: 'Rainer <rainer@t-online.example>',
    subject: 'WG: Ihr ELSTER-Postfach',
    text: '-----Original-Nachricht-----\nVon: ELSTER <noreply@elster.de>\nBetreff: Ihr ELSTER-Postfach\n\nIn Ihrem Postfach liegt eine neue Nachricht.',
  });
  assert.deepEqual(ids(result), []);
});

test('spaced out brand names are found, words that only contain the letters are not', () => {
  assert.deepEqual(ids(rules.analyze({ from: 'EL STE R Service <a@hotmail.example>' })), ['brand-name']);
  assert.deepEqual(ids(rules.analyze({ from: 'Hotel Sternen <info@hotel-sternen.example>' })), []);
});

test('brand mail with the logo from Wikipedia or imgur', () => {
  const result = rules.analyze({
    from: '"McAfee Abrechnungsdienst" <sicherheit@zufall-domain.example>',
    replyTo: 'reply@andere-domain.example',
    subject: 'Sicherheitswarnung: 4 Bedrohungen erfordern sofortiges Handeln',
    html: '<img src="https://thumb.wikimedia.org/wikipedia/commons/thumb/c/cf/McAfee_logo.svg/500px-McAfee_logo.svg.png" alt="McAfee"><p>Ihre Zahlung wurde abgelehnt, Ihr Schutz wurde ausgesetzt.</p>',
  });
  assert.deepEqual(ids(result).sort(), ['brand-name', 'image-foreign-host', 'pressure', 'reply-to'].sort());
  assert.equal(result.level, 'phishing');
  assert.deepEqual(ids(rules.analyze({ from: 'Shop <news@shop.example>', html: '<img src="https://i.imgur.com/abc.png">' })), ['image-foreign-host']);
  assert.deepEqual(ids(rules.analyze({ from: 'Shop <news@shop.example>', html: '<img src="https://cdn.shop.example/logo.png">' })), []);
});

test('parcel and subscription brands', () => {
  assert.deepEqual(ids(rules.analyze({ from: 'PostNord <dummy@zufall.example>', html: '<a href="https://storage.googleapis.com/told/index.html">Betal</a>' })).sort(), ['brand-name', 'link-hosting']);
  assert.deepEqual(ids(rules.analyze({ from: 'Spotify <send6@zufall.example>', subject: 'Your Premium Access is Ending Soon' })).sort(), ['brand-name', 'pressure']);
  assert.deepEqual(ids(rules.analyze({ from: 'Spotify <no-reply@spotify.com>', subject: 'Dein Wochenmix' })), []);
});

test('cold advertising from a generic mailing domain', () => {
  const advertising = {
    from: '"Tankkarten-Vergleich" <news@news-service.example>',
    subject: 'Tankkarte schon ab 1 Fahrzeug – Angebote kostenlos vergleichen',
    headers: { 'list-unsubscribe': ['<https://link.news-service.example/unsubscribe>'] },
    html: '<p>Hallo,</p><p>Kostenlose Vergleichsangebote für Tankkarten.</p>',
  };
  const result = rules.analyze(advertising);
  assert.deepEqual(ids(result), ['generic-sender-domain', 'slogan-sender-name', 'lead-advertising']);
  assert.equal(result.level, 'phishing');
  // a company newsletter from its own domain is fine, as is a single mail from a generic domain
  assert.deepEqual(ids(rules.analyze(Object.assign({}, advertising, { from: 'Tankstelle Meier <news@tankstelle-meier.example>' }))), []);
  assert.deepEqual(ids(rules.analyze({ from: 'Hans <hans@mail-service.example>', html: '<p>Hallo Mario, bis morgen!</p>' })), []);
});

test('advertising slogan as sender name of a generic mailing domain', () => {
  const wine = {
    from: '"Spanische Rotwein-Highlights" <news@news-des-tages.example>',
    subject: 'Gran Reserva: Jetzt 52 % günstiger',
    headers: { 'list-unsubscribe': ['<https://link.news-des-tages.example/unsubscribe>'] },
    html: '<p>6 Flaschen versandkostenfrei</p>',
  };
  assert.deepEqual(ids(rules.analyze(wine)), ['generic-sender-domain', 'slogan-sender-name']);
  assert.equal(rules.analyze(wine).level, 'phishing');
  assert.deepEqual(ids(rules.analyze(Object.assign({}, wine, { from: '"Gratis testen" <news@meine-nachricht.example>' }))), ['generic-sender-domain', 'slogan-sender-name']);
  // a slogan from the company's own domain is fine
  assert.deepEqual(ids(rules.analyze(Object.assign({}, wine, { from: '"Weinhaus Highlights" <news@weinhaus-meier.example>' }))), []);
});

test('ticket number as sender name, contact of another company, lower-case name after the greeting', () => {
  const ticket = {
    from: 'Ticket Nr. 82742***91375 <news@hyanusconsulting.example>',
    to: 'mario@example.org',
    subject: 'Zeitkritisch: Bitte bestätigen Sie die Mitteilung',
    html: '<p>Hallo, mario<br>für Sie ist eine neue Mitteilung eingegangen.</p><p>Schreiben Sie uns an <a href="mailto:contact@eb.example">contact@eb.example</a>.</p>',
  };
  const result = rules.analyze(ticket);
  assert.deepEqual(ids(result), ['recipient-name', 'ticket-sender-name', 'contact-other-domain', 'pressure']);
  assert.equal(result.level, 'phishing');
  // "Hallo Mario" with a capital letter and a contact address of the sender's own company are fine
  const genuine = Object.assign({}, ticket, {
    from: 'Kundenservice <service@shop.example>',
    subject: 'Ihre Bestellung',
    html: '<p>Hallo Mario,</p><p>Fragen? <a href="mailto:hilfe@shop.example">hilfe@shop.example</a></p>',
  });
  assert.deepEqual(ids(rules.analyze(genuine)), []);
});

test('mail through a private relay (Hide My Email)', () => {
  const relayed = {
    from: 'Claude Team <no-reply_at_email_claude_com_abc@privaterelay.appleid.com>',
    to: 'abc@privaterelay.appleid.com',
    subject: 'Welcome to Claude',
    headers: { 'x-original-to': ['mario@example.org'], 'list-unsubscribe-post': ['List-Unsubscribe=One-Click'] },
    html: '<p>Welcome!</p><p><a href="https://example.com/unsubscribe">Unsubscribe</a></p>',
  };
  assert.deepEqual(ids(rules.analyze(relayed)), []);
});
