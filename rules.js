/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

/*
 * Phishing-Check: rules
 *
 * Pure functions without Thunderbird APIs, so they can be tested with Node.
 * analyze() gets a normalized mail (see normalizeMail() in background.js) and
 * returns the score and the findings that led to it.
 */
(function (root) {
  'use strict';

  /** Brands that are often faked, with the domains they really send from. */
  const BRANDS = {
    'paypal': ['paypal.com', 'paypal.de', 'paypal-mail.com', 'paypal-communication.com'],
    'amazon': ['amazon.de', 'amazon.com', 'amazon.co.uk', 'amazonses.com', 'marketplace.amazon.de'],
    'sparkasse': ['sparkasse.de', 's-kreditpartner.de', 'sparkassen-finanzportal.de'],
    'volksbank': ['vr.de', 'volksbank.de', 'atruvia.de'],
    'raiffeisen': ['vr.de', 'raiffeisenbank.de', 'atruvia.de'],
    'deutsche bank': ['db.com', 'deutsche-bank.de'],
    'commerzbank': ['commerzbank.de', 'commerzbank.com'],
    'postbank': ['postbank.de'],
    'comdirect': ['comdirect.de'],
    'ing': ['ing.de', 'ing.com'],
    'dkb': ['dkb.de'],
    'n26': ['n26.com'],
    'dhl': ['dhl.de', 'dhl.com', 'deutschepost.de'],
    'deutsche post': ['deutschepost.de', 'dhl.de'],
    'telekom': ['telekom.de', 't-online.de', 'telekom.com'],
    'vodafone': ['vodafone.de', 'vodafone.com'],
    'microsoft': ['microsoft.com', 'office.com', 'outlook.com', 'live.com', 'microsoftonline.com'],
    'outlook': ['microsoft.com', 'outlook.com', 'office.com'],
    'apple': ['apple.com', 'icloud.com', 'itunes.com', 'appleid.com'],
    'icloud': ['apple.com', 'icloud.com'],
    'netflix': ['netflix.com'],
    'ebay': ['ebay.de', 'ebay.com'],
    'dropbox': ['dropbox.com', 'dropboxmail.com'],
    'google': ['google.com', 'accounts.google.com', 'gmail.com'],
    'elster': ['elster.de'],
    'finanzamt': ['elster.de'],
    'mastercard': ['mastercard.de', 'mastercard.com'],
    'visa': ['visa.de', 'visa.com'],
    'hermes': ['hermesworld.com', 'myhermes.de', 'hermes-europe.de', 'hermes-logistik-gruppe.de'],
    'gls': ['gls-group.eu', 'gls-group.com', 'gls-pakete.de'],
    'dpd': ['dpd.de', 'dpd.com'],
    'fedex': ['fedex.com'],
    'mediamarkt': ['mediamarkt.de', 'mediamarkt.com', 'mediamarktsaturn.com'],
    'saturn': ['saturn.de', 'mediamarktsaturn.com'],
    'zalando': ['zalando.de', 'zalando.com'],
    'doctolib': ['doctolib.de', 'doctolib.com', 'doctolib.fr'],
    'check24': ['check24.de'],
    'adac': ['adac.de'],
    'lidl': ['lidl.de', 'lidl.com'],
    'aldi': ['aldi-sued.de', 'aldi-nord.de', 'aldi.de'],
    'kleinanzeigen': ['kleinanzeigen.de'],
    'postnord': ['postnord.dk', 'postnord.se', 'postnord.no', 'postnord.fi', 'postnord.com'],
    'mcafee': ['mcafee.com', 'mcafee.de'],
    'norton': ['norton.com', 'nortonlifelock.com', 'gen.digital'],
    'avira': ['avira.com'],
    'kaspersky': ['kaspersky.com', 'kaspersky.de'],
    'spotify': ['spotify.com'],
    'höhle der löwen': ['vox.de', 'rtl.de'],
  };

  /** Brands that are mentioned too often by others to judge a subject by them. */
  const BRANDS_NOT_IN_SUBJECT = ['google', 'microsoft', 'apple', 'outlook', 'icloud', 'ing', 'visa', 'saturn'];

  /** Country domains from which German mail is unusual. */
  const UNUSUAL_COUNTRY_TLDS = ['jp', 'br', 'cn', 'ru', 'vn', 'in', 'id', 'tr', 'ar', 'mx', 'cl', 'co', 'pe', 'ng', 'za', 'kr', 'tw', 'th', 'my', 'ph', 'pk', 'ir', 'ua', 'by', 'kz', 'ke', 'gh', 'bd', 'lk', 'np', 'ec', 've', 'uy', 'py', 'bo', 'tn', 'ma', 'eg', 'sa', 'ae', 'hk', 'sg', 'top', 'xyz', 'icu', 'cyou', 'sbs', 'click', 'buzz'];

  /** Hosting and redirect services where anybody can put a page or a redirect. */
  const FREE_HOSTING = ['run.app', 'web.app', 'firebaseapp.com', 'appspot.com', 'pages.dev', 'workers.dev', 'r2.dev', 'github.io', 'netlify.app', 'vercel.app', 'glitch.me', 'blogspot.com', 'wixsite.com', 'weebly.com', 'webflow.io', 'share.google', 'sites.google.com', 'storage.googleapis.com', 'azurewebsites.net', 'blob.core.windows.net', 'ipfs.io', 'dweb.link', 'trycloudflare.com', 'onrender.com', 'herokuapp.com', 'ngrok.io', 'ngrok-free.app', 'framer.app', 'canva.site', 'notion.site', 'jimdosite.com'];

  const SPAM_PHRASES = ['manneskraft', 'potenz', 'erektion', 'viagra', 'cialis', 'liebesspiel', 'lustmomente', 'im schlafzimmer', 'im bett', 'leistungssteigernd', 'neutral verpackt', 'diskrete lieferung', 'ärztliche abwicklung',
    'fordere deinen preis', 'fordern sie ihren preis', 'preis anfordern', 'ihr preis wartet', 'bonusgeschenk', 'treueprämie', 'jubiläums-set', 'gratis-set',
    'millionen euro', 'millionen dollar', 'chancen auf die millionen', 'chance auf die millionen', 'ziehung', 'lotterie', 'jackpot', 'glückslos', 'millionen us-dollar', 'gemeinnütziges projekt', 'kein eigenes geld', 'erbschaft', 'nachlass', 'begünstigter', 'treuhand', 'spende von', 'wohltätig', 'abnehmen', 'abnehmspritze', 'fettverbrennung', 'gewinnspiel', 'verlosung', 'gutschein gewinnen', 'guthaben gewinnen', '100 % gratis', '100% gratis', 'kryptowährung', 'bitcoin', 'passives einkommen', 'tv-auftritt', 'höhle der löwen', 'männer-formel', 'casino', 'freispiele'];

  /** Mail services where anybody can get an address. */
  const FREEMAIL = ['gmail.com', 'googlemail.com', 'yahoo.com', 'yahoo.de', 'outlook.com', 'outlook.de', 'hotmail.com', 'hotmail.de', 'live.com', 'live.de', 'msn.com', 'aol.com', 'aol.de', 'icloud.com', 'me.com', 'gmx.de', 'gmx.net', 'gmx.at', 'gmx.ch', 'web.de', 't-online.de', 'freenet.de', 'proton.me', 'protonmail.com', 'mail.ru', 'yandex.ru', 'yandex.com', 'mail.com', 'zoho.com'];

  /** Local parts that are no names, they also appear as normal words in texts. */
  const GENERIC_LOCAL_PARTS = ['info', 'kontakt', 'contact', 'mail', 'email', 'office', 'post', 'service', 'support', 'admin', 'webmaster', 'team', 'hallo', 'hello', 'sales', 'news', 'rechnung', 'buchhaltung', 'bilder', 'verkauf', 'bestellung', 'shop', 'kunden', 'privat', 'home', 'familie'];

  const GREETING = '(?:hallo|hi|hey|moin|guten\\s+(?:tag|morgen|abend)|liebe[rs]?|sehr\\s+geehrte[rs]?|dear|für)';

  /** Hints that a mail is a newsletter or other mass mail. */
  const MASS_MAIL_MARKERS = /online.?version|webansicht|webseitenansicht|im browser (?:an)?(?:sehen|zeigen|öffnen)|onlineview|newsletter (?:ab)?bestellen|newsletter abmelden|vom newsletter|abmelden|abbestellen|unsubscribe/i;

  const GERMAN_WORDS = [' und ', ' der ', ' die ', ' das ', ' sie ', ' ihr ', ' ihre ', ' nicht ', ' mit ', ' für ', ' wir ', ' ist '];

  /** Letters from other alphabets that look like latin ones. */
  const CONFUSABLES = {
    'а': 'a', 'в': 'b', 'е': 'e', 'ё': 'e', 'к': 'k', 'м': 'm', 'н': 'h', 'о': 'o', 'р': 'p', 'с': 'c', 'т': 't', 'у': 'y', 'х': 'x',
    'і': 'i', 'ї': 'i', 'ј': 'j', 'ѕ': 's', 'ԁ': 'd', 'һ': 'h', 'ԝ': 'w', 'ӏ': 'l', 'ɡ': 'g', 'ν': 'v', 'υ': 'u', 'ο': 'o',
    'α': 'a', 'ε': 'e', 'ι': 'i', 'κ': 'k', 'ρ': 'p', 'τ': 't', 'χ': 'x', 'β': 'b', 'ϲ': 'c',
    'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M', 'Н': 'H', 'О': 'O', 'Р': 'P', 'С': 'C', 'Т': 'T', 'Х': 'X', 'І': 'I', 'Ј': 'J', 'Ѕ': 'S',
    'Α': 'A', 'Β': 'B', 'Ε': 'E', 'Η': 'H', 'Ι': 'I', 'Κ': 'K', 'Μ': 'M', 'Ν': 'N', 'Ο': 'O', 'Ρ': 'P', 'Τ': 'T', 'Χ': 'X', 'Υ': 'Y', 'Ζ': 'Z',
  };

  /** Second level domains below which the registrable domain has three labels. */
  const TWO_LEVEL_SUFFIXES = ['co.uk', 'org.uk', 'ac.uk', 'com.au', 'co.at', 'or.at', 'co.jp', 'com.br', 'co.nz'];

  /** Endings of link texts that are read as a domain (keeps "v0.9.0" or "README.md" out). */
  const COMMON_TLDS = ['de', 'com', 'net', 'org', 'eu', 'at', 'ch', 'info', 'biz', 'io', 'co', 'uk', 'fr', 'nl', 'it', 'es', 'be', 'pl', 'online', 'shop', 'app'];

  const SHORTENERS = ['bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'is.gd', 'ow.ly', 'buff.ly', 'rebrand.ly', 'cutt.ly', 'shorturl.at', 'rb.gy', 't.ly', 'pinurl.to', 'tiny.cc', 'v.gd', 's.id', 'urlz.fr', 'shorturl.asia', 'qrco.de'];

  /** HTML entities that appear in German mails ("Pr&auml;mie"). */
  const ENTITIES = { auml: 'ä', ouml: 'ö', uuml: 'ü', Auml: 'Ä', Ouml: 'Ö', Uuml: 'Ü', szlig: 'ß', ndash: '–', mdash: '—', euro: '€', quot: '"', apos: "'", lt: '<', gt: '>', bdquo: '„', ldquo: '“', rdquo: '”' };

  const DANGEROUS_EXTENSIONS = ['exe', 'scr', 'com', 'bat', 'cmd', 'js', 'jse', 'vbs', 'vbe', 'wsf', 'hta', 'msi', 'ps1', 'jar', 'lnk', 'iso', 'img', 'vhd', 'html', 'htm', 'shtml', 'svg'];
  const ARCHIVE_EXTENSIONS = ['zip', 'rar', '7z', 'gz', 'tar', 'cab', 'arj'];

  const PRESSURE_PHRASES = [
    'konto wurde gesperrt', 'konto gesperrt', 'konto eingeschränkt', 'zugang gesperrt', 'vorübergehend gesperrt',
    'innerhalb von 24 stunden', 'innerhalb von 48 stunden', 'letzte mahnung', 'letzte erinnerung',
    'ungewöhnliche aktivität', 'verdächtige aktivität', 'ungewöhnliche anmeldung',
    'bestätigen sie ihre identität', 'bestätigen sie ihre daten', 'verifizieren sie ihr konto', 'daten aktualisieren',
    'ihre zahlung ist fehlgeschlagen', 'zahlung fehlgeschlagen', 'paket konnte nicht zugestellt werden', 'zustellgebühr',
    'ihr postfach ist voll', 'speicherplatz ist voll', 'passwort läuft ab',
    'sie haben gewonnen', 'rückerstattung', 'steuerrückerstattung',
    'verify your account', 'account suspended', 'unusual activity', 'confirm your identity', 'within 24 hours',
    'zahlung wurde abgelehnt', 'zahlung abgelehnt', 'schutz wurde ausgesetzt', 'schutz sofort reaktivieren', 'aktualisieren sie jetzt ihre daten',
    'bedrohungen wurden', 'sofortiges handeln', 'zeitkritisch', 'wartet auf ihre rückmeldung', 'prüfung und antwort', 'payment declined', 'payment failed', 'update your payment', 'access is ending', 'subscription has expired',
  ];

  /** Free image hosts: real companies do not take their own logo from Wikipedia or imgur. */
  const FOREIGN_IMAGE_HOSTS = ['wikimedia.org', 'wikipedia.org', 'imgur.com', 'ibb.co', 'postimg.cc', 'postimages.org', 'imageshack.com', 'tinypic.com', 'gyazo.com'];

  /** Words of sender domains that stand for "some mailing service" rather than a company ("news-service.net"). */
  const GENERIC_DOMAIN_WORDS = ['news', 'newsletter', 'letter', 'service', 'services', 'mail', 'mails', 'mailing', 'mailer', 'info', 'infos', 'marketing', 'promo', 'promotion', 'angebot', 'angebote', 'deal', 'deals', 'versand', 'send', 'sender', 'kampagne', 'campaign', 'update', 'updates', 'notify', 'notification',
    'nachricht', 'nachrichten', 'neuigkeiten', 'aktuell', 'heute', 'tages', 'tag', 'meine', 'mein', 'dein', 'deine', 'ihre', 'des', 'der', 'die', 'das'];

  /** Words of a sender name that is an advertising slogan rather than a company ("Gratis testen", "Spanische Rotwein-Highlights"). */
  const SLOGAN_NAME_WORDS = ['highlights', 'gratis', 'testen', 'vergleich', 'angebot', 'angebote', 'tipps', 'deals', 'vorteil', 'vorteile', 'aktion', 'sparen', 'rabatt', 'gutschein', 'exklusiv', 'neuheiten', 'schnäppchen'];

  /** Services that forward mail from a private alias ("Hide My Email"): the alias is the recipient's own address. */
  const RELAY_DOMAINS = ['privaterelay.appleid.com', 'duck.com', 'mozmail.com', 'simplelogin.com', 'simplelogin.co', 'aleeas.com', 'anonaddy.me', 'addy.io'];

  /** A ticket or case number as sender name: "Ticket Nr. 82742***91375", "Vorgang 123456". */
  const TICKET_NAME = /^\s*(?:ticket|vorgang|vorgangs?nummer|fall|case|referenz|ref\.?|auftrag|kunden?nummer)\s*(?:nr\.?|nummer|no\.?|#|:)?\s*[\d*#x\-\s]{5,}$/i;

  /** Lead-generation phrases of cold advertising ("Angebote kostenlos vergleichen"). */
  const LEAD_PHRASES = ['kostenlos vergleichen', 'vergleichsangebote', 'unverbindliche angebote', 'angebote anfordern', 'angebote einholen', 'jetzt vergleichen'];

  function lower(value) {
    return String(value || '').toLowerCase();
  }

  /** "Max Muster <max@example.com>" -> { name: 'Max Muster', address: 'max@example.com' } */
  function parseAddress(value) {
    const text = String(value || '').trim();
    const angle = text.match(/^(.*)<([^<>]+)>\s*$/);
    if (angle) {
      return { name: angle[1].trim().replace(/^"(.*)"$/, '$1').trim(), address: lower(angle[2].trim()) };
    }
    const plain = text.match(/[^\s<>"]+@[^\s<>"]+/);
    return { name: '', address: plain ? lower(plain[0]) : '' };
  }

  function domainOf(address) {
    const at = lower(address).lastIndexOf('@');
    return at === -1 ? '' : lower(address).slice(at + 1).replace(/[>.\s]+$/, '');
  }

  function hostOf(url) {
    const match = String(url || '').trim().match(/^[a-z][a-z0-9+.-]*:\/\/(?:[^@/?#]*@)?([^/:?#]+)/i);
    if (!match) {
      return '';
    }
    let host = match[1];
    try {
      host = decodeURIComponent(host);
    } catch (error) {
      // keep the raw host
    }
    return lower(host).replace(/\.$/, '');
  }

  /** Invisible characters used to break up words for spam filters (not the joiners used by emoji). */
  const INVISIBLE = /[\u200b\u200e\u200f\u2060\u2061\u2062\u2063\ufeff]/g;

  /** www.login.paypal.co.uk -> paypal.co.uk */
  function baseDomain(host) {
    const labels = lower(host).split('.').filter(Boolean);
    if (labels.length <= 2) {
      return labels.join('.');
    }
    const lastTwo = labels.slice(-2).join('.');
    return TWO_LEVEL_SUFFIXES.includes(lastTwo) ? labels.slice(-3).join('.') : lastTwo;
  }

  function isIpAddress(host) {
    return /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.startsWith('[');
  }

  function belongsTo(domain, allowed) {
    const base = baseDomain(domain);
    return allowed.some((entry) => domain === entry || domain.endsWith('.' + entry) || base === entry);
  }

  /** Both hosts belong to the same company: same domain or domains of the same brand. */
  function sameOwner(hostA, hostB) {
    const a = baseDomain(hostA);
    const b = baseDomain(hostB);
    return a === b || Object.values(BRANDS).some((domains) => belongsTo(hostA, domains) && belongsTo(hostB, domains));
  }

  function brandPattern(brand) {
    return new RegExp('(^|[^a-z0-9äöüß])' + brand.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '($|[^a-z0-9äöüß])', 'i');
  }

  function stripTags(html) {
    return String(html || '')
      .replace(/<(script|style)[\s\S]*?<\/\1>/gi, ' ')
      .replace(/<[^>]+>/g, ' ')
      .replace(/&nbsp;/gi, ' ')
      .replace(/&#(\d+);/g, (all, code) => String.fromCodePoint(Number(code)))
      .replace(/&#x([0-9a-f]+);/gi, (all, code) => String.fromCodePoint(parseInt(code, 16)))
      .replace(/&([a-z]+);/gi, (all, name) => ENTITIES[name] ?? all)
      .replace(/&amp;/gi, '&')
      .replace(/\s+/g, ' ')
      .trim();
  }

  /** All links of an HTML body as { href, text }. */
  function extractLinks(html) {
    const links = [];
    const pattern = /<a\b[^>]*?\bhref\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))[^>]*>([\s\S]*?)<\/a>/gi;
    let match;
    while ((match = pattern.exec(String(html || ''))) !== null) {
      links.push({ href: (match[1] ?? match[2] ?? match[3] ?? '').replace(/&amp;/g, '&').trim(), text: stripTags(match[4]) });
    }
    return links;
  }

  /**
   * Results of the own mail server. It adds its Authentication-Results headers on top,
   * so only the headers with the server name of the first one are trusted.
   */
  function authenticationResults(headers) {
    const values = (headers['authentication-results'] || []).map(lower);
    const server = values.length ? values[0].split(/[;\s]/)[0] : '';
    const own = values.filter((value) => value.split(/[;\s]/)[0] === server).join('; ');
    const result = (method) => {
      const found = [...own.matchAll(new RegExp('\\b' + method + '=([a-z]+)', 'g'))].map((match) => match[1]);
      if (found.includes('fail')) {
        return 'fail';
      }
      return found.includes('pass') ? 'pass' : (found[0] || '');
    };
    return { spf: result('spf'), dkim: result('dkim'), dmarc: result('dmarc') };
  }

  /** Replaces look-alike letters and digits so "Dосtо|іb" and "DoctoIib" both become "doctoiib". */
  function fold(value) {
    return Array.from(String(value || '').replace(INVISIBLE, ''), (character) => CONFUSABLES[character] || character).join('')
      .toLowerCase()
      .replace(/[l|1!]/g, 'i')
      .replace(/0/g, 'o');
  }

  /** Words that mix latin letters with cyrillic or greek ones. */
  function mixedScriptWords(value) {
    return String(value || '').split(/[^\p{L}]+/u)
      .filter((word) => /\p{Script=Latin}/u.test(word) && /[\p{Script=Cyrillic}\p{Script=Greek}]/u.test(word));
  }

  function hasBrand(text, brand) {
    if (brand === 'ing') {
      // only the bank in capitals, not "Dipl.-Ing." or words ending in -ing
      return /(^|[^A-Za-z])ING([^A-Za-z.]|$)/.test(String(text || ''));
    }
    const folded = fold(text);
    if (brandPattern(fold(brand)).test(folded)) {
      return true;
    }
    // spaced out to fool filters: "EL STE R", "ELS TE R"
    if (brand.length >= 5 && /^[a-zäöü0-9]+$/.test(brand)) {
      const spaced = Array.from(fold(brand)).map((letter) => letter.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('[ \\t]?');
      return new RegExp('(^|[^a-z0-9äöüß])' + spaced + '($|[^a-z0-9äöüß])', 'i').test(folded);
    }
    return false;
  }

  function visibleText(mail) {
    return (mail.text.trim() !== '' ? mail.text : stripTags(mail.html)).replace(/\s+/g, ' ').trim();
  }

  function isTrusted(domain, trustedDomains) {
    return domain !== '' && belongsTo(domain, (trustedDomains || []).map(lower));
  }

  /* ---------------------------------------------------------------- rules */

  function ruleAuthentication(mail) {
    const auth = authenticationResults(mail.headers);
    const findings = [];
    if (auth.dmarc === 'fail') {
      findings.push({ id: 'dmarc', score: 4, text: 'Die Absenderdomain hat die DMARC-Prüfung nicht bestanden – der Absender ist sehr wahrscheinlich gefälscht.' });
    }
    if (['fail', 'softfail'].includes(auth.spf)) {
      findings.push({ id: 'spf', score: 2, text: 'Der versendende Server ist für die Absenderdomain nicht zugelassen (SPF ' + auth.spf + ').' });
    }
    if (auth.dkim === 'fail') {
      findings.push({ id: 'dkim', score: 2, text: 'Die digitale Signatur der Mail ist ungültig (DKIM fail).' });
    }
    if (['none', 'neutral'].includes(auth.spf) && auth.dkim !== 'pass') {
      findings.push({ id: 'no-auth', score: 1, text: 'Die Absenderdomain lässt sich nicht überprüfen (weder SPF noch DKIM).' });
    }
    return findings;
  }

  function ruleDisplayNameAddress(mail) {
    const inName = mail.from.name.match(/[^\s<>"()]+@[^\s<>"()]+/);
    if (inName && lower(inName[0]) !== mail.from.address) {
      return [{ id: 'display-name-address', score: 3, text: 'Im Anzeigenamen steht die Adresse ' + inName[0] + ', die Mail kommt aber von ' + mail.from.address + '.' }];
    }
    return [];
  }

  function ruleBrand(mail) {
    const domain = domainOf(mail.from.address);
    for (const [brand, domains] of Object.entries(BRANDS)) {
      if (belongsTo(domain, domains)) {
        continue;
      }
      if (hasBrand(mail.from.name, brand)) {
        return [{ id: 'brand-name', score: 4, text: 'Der Absender nennt sich „' + mail.from.name + '“, schreibt aber von ' + domain + ' – das ist keine Domain von ' + brand + '.' }];
      }
      // "ing" is part of too many words to look for it inside a domain
      if (brand !== 'ing' && !brand.includes(' ') && baseDomain(domain).includes(brand)) {
        return [{ id: 'brand-domain', score: 4, text: 'Die Absenderdomain ' + domain + ' enthält „' + brand + '“, gehört aber nicht zu ' + brand + '.' }];
      }
    }
    // a forward carries the subject and the top of the original mail, its sender is judged by ruleForwarded()
    if (forwardedMail(mail)) {
      return [];
    }
    for (const [brand, domains] of Object.entries(BRANDS)) {
      if (!BRANDS_NOT_IN_SUBJECT.includes(brand) && !belongsTo(domain, domains) && hasBrand(mail.subject, brand)) {
        return [{ id: 'brand-subject', score: 3, text: 'Der Betreff nennt ' + brand + ', die Mail kommt aber von ' + domain + '.' }];
      }
    }
    // the brand as page title or at the very top of the mail, where the logo usually is
    const title = stripTags((mail.html.match(/<title[^>]*>([\s\S]*?)<\/title>/i) || ['', ''])[1]);
    const top = stripTags(mail.html.replace(/<title[^>]*>[\s\S]*?<\/title>/i, '')).slice(0, 80) || mail.text.trim().slice(0, 80);
    for (const [brand, domains] of Object.entries(BRANDS)) {
      if (!BRANDS_NOT_IN_SUBJECT.includes(brand) && !belongsTo(domain, domains) && (hasBrand(title, brand) || hasBrand(top, brand))) {
        return [{ id: 'brand-body', score: 3, text: 'Die Mail tritt als ' + brand + ' auf (Titel bzw. Kopf der Mail), kommt aber von ' + domain + '.' }];
      }
    }
    return [];
  }

  function ruleMixedScript(mail) {
    const words = mixedScriptWords(mail.from.name + ' ' + mail.subject);
    if (words.length === 0) {
      return [];
    }
    return [{ id: 'mixed-script', score: 4, text: 'Absendername oder Betreff enthalten getarnte Buchstaben aus anderen Alphabeten (z. B. „' + words.slice(0, 2).join('“, „') + '“) – so werden Spamfilter umgangen.' }];
  }

  function ruleForeignDomain(mail) {
    const domain = domainOf(mail.from.address);
    const tld = domain.split('.').pop();
    const text = ' ' + lower(mail.subject + ' ' + visibleText(mail)) + ' ';
    const german = GERMAN_WORDS.filter((word) => text.includes(word)).length >= 3;
    if (german && UNUSUAL_COUNTRY_TLDS.includes(tld)) {
      return [{ id: 'foreign-domain', score: 2, text: 'Eine deutschsprachige Mail kommt von der ausländischen Domain ' + domain + '.' }];
    }
    return [];
  }

  function ruleRecipient(mail) {
    const findings = [];
    const recipients = (String(mail.to || '').match(/[^\s<>",;]+@[^\s<>",;]+/g) || []).map(lower);
    const start = visibleText(mail).slice(0, 400);
    const escape = (value) => value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    // the address as salutation: "Hallo info@example.org," / "Reserviert für info@example.org"
    const used = recipients.find((address) => new RegExp(GREETING + '\\s+' + escape(address) + '|' + escape(address) + '\\s*,', 'i').test(start));
    if (used) {
      findings.push({ id: 'recipient-address', score: 2, text: 'Die Mail spricht dich mit deiner Mailadresse (' + used + ') statt mit deinem Namen an.' });
    }
    // the local part as name, written in lower case: "E-Rezept wartet, mario" / "Guten Abend mario,"
    const localParts = recipients.filter((address) => !/(^|[.@-])no-?reply([.-]|$)/.test(address))
      .map((address) => address.split('@')[0])
      .filter((local) => /^[a-z]{3,}$/.test(local) && !GENERIC_LOCAL_PARTS.includes(local));
    // as a name it follows a comma in the subject ("wartet, mario") or comes before one in the text ("Guten Abend mario,")
    const name = localParts.find((local) => new RegExp(',\\s*' + local + '\\s*[!?.]*$', 'u').test(String(mail.subject))
      || new RegExp('(^|[^\\p{L}])' + local + '\\s*,', 'u').test(start.slice(0, 200))
      // after a greeting without a comma: "Hallo, mario<br>Für Sie …" (the greeting in any case, the name only in lower case)
      || (new RegExp(GREETING + '\\s*,?\\s+(' + local + ')(?![\\p{L}])', 'iu').exec(start.slice(0, 300)) || [])[1] === local);
    if (name) {
      findings.push({ id: 'recipient-name', score: 2, text: 'Die Mail nennt dich „' + name + '“ – den Anfang deiner Mailadresse, kleingeschrieben. Das ist typisch für automatisch erzeugten Spam.' });
    }
    return findings;
  }

  function ruleMassMail(mail) {
    const findings = [];
    // since 2024 big mail providers require an unsubscribe header from everybody sending mass mail
    // relays like Apple's "Hide My Email" drop List-Unsubscribe but keep List-Unsubscribe-Post
    const unsubscribe = mail.headers['list-unsubscribe'] || mail.headers['list-unsubscribe-post'];
    if (mail.headers.from && !unsubscribe && MASS_MAIL_MARKERS.test(mail.text + ' ' + mail.html)) {
      findings.push({ id: 'mass-mail-no-unsubscribe', score: 3, text: 'Die Mail ist ein Newsletter, hat aber keine Abmelde-Kopfzeile, wie sie seriöse Versender inzwischen mitschicken müssen.' });
    }
    // "mario@example.org" <mario@example.org>: the sender knows nothing but the address, typical for bought lists
    const recipients = String(mail.to || '').split(/,(?=(?:[^"]*"[^"]*")*[^"]*$)/).map(parseAddress);
    if (recipients.some((recipient) => recipient.address && lower(recipient.name) === recipient.address)) {
      findings.push({ id: 'address-as-name', score: 2, text: 'Als Empfängername steht nur deine Mailadresse – der Absender kennt deinen Namen nicht.' });
    }
    return findings;
  }

  function ruleSpamWords(mail) {
    const text = lower(mail.from.name + ' ' + mail.subject + ' ' + visibleText(mail));
    const found = SPAM_PHRASES.filter((phrase) => text.includes(phrase));
    if (found.length === 0) {
      return [];
    }
    return [{ id: 'spam-words', score: Math.min(found.length, 2), text: 'Typische Spam-Themen: „' + found.slice(0, 3).join('“, „') + '“.' }];
  }

  function ruleReplyTo(mail) {
    const fromDomain = domainOf(mail.from.address);
    const reply = mail.replyTo.address;
    const replyDomain = domainOf(reply);
    if (!reply || !fromDomain || !replyDomain || sameOwner(fromDomain, replyDomain)) {
      return [];
    }
    if (belongsTo(replyDomain, FREEMAIL) && !belongsTo(fromDomain, FREEMAIL)) {
      return [{ id: 'reply-to-freemail', score: 3, text: 'Die Mail kommt von ' + fromDomain + ', Antworten gehen aber an die private Adresse ' + reply + '.' }];
    }
    return [{ id: 'reply-to', score: 2, text: 'Antworten gehen nicht an den Absender, sondern an ' + reply + '.' }];
  }

  /**
   * The mail was delivered to you, but is addressed to somebody else and is no mailing list:
   * you only got a blind copy of a mass mailing.
   */
  function ruleOtherRecipient(mail) {
    const header = (name) => (mail.headers[name] || []).join(', ');
    const delivered = (header('x-original-to') + ', ' + header('delivered-to')).match(/[^\s<>",;]+@[^\s<>",;]+/g) || [];
    const recipients = String(mail.to || '').match(/[^\s<>",;]+@[^\s<>",;]+/g) || [];
    if (delivered.length === 0 || recipients.length === 0 || mail.headers['list-id'] || mail.headers['list-unsubscribe']) {
      return [];
    }
    const own = delivered.map(lower);
    if (recipients.some((address) => own.includes(lower(address)) || RELAY_DOMAINS.includes(domainOf(lower(address))))) {
      return [];
    }
    return [{ id: 'other-recipient', score: 2, text: 'Die Mail ist an ' + recipients[0] + ' adressiert, nicht an dich – du hast nur eine verdeckte Kopie einer Massenmail bekommen.' }];
  }

  /** Words broken up by invisible characters: "wend\u200fen", "ELS\u200fTE\u200fR". */
  function ruleHiddenCharacters(mail) {
    const text = mail.subject + ' ' + mail.from.name + ' ' + mail.text + ' ' + stripTags(mail.html);
    const inside = text.match(/\p{L}[\u200b\u200e\u200f\u2060\u2061\u2062\u2063\ufeff]+\p{L}/gu) || [];
    if (inside.length < 3) {
      return [];
    }
    return [{ id: 'hidden-characters', score: 3, text: 'In ' + inside.length + ' Wörtern stecken unsichtbare Zeichen – so werden Spamfilter ausgetrickst.' }];
  }

  /** Text of an HTML body with line breaks kept, to read forwarded header blocks. */
  function htmlToLines(html) {
    return stripTags(String(html || '').replace(/<br\s*\/?>|<\/(?:p|div|tr|table|h\d|li)>/gi, '\u2028'))
      .replace(/ ?\u2028 ?/g, '\n');
  }

  const FORWARD_MARKER = /-{3,}\s*(?:weitergeleitete nachricht|original-?nachricht|forwarded message|original message)\s*-{3,}/i;

  /** The original mail inside a forward, as far as the forwarded header block tells. */
  function forwardedMail(mail) {
    const text = mail.text.trim() !== '' ? mail.text : htmlToLines(mail.html);
    const start = text.search(FORWARD_MARKER);
    if (start === -1) {
      return null;
    }
    const block = text.slice(start).split(/\r?\n/).slice(1, 16).join('\n');
    const field = (names) => {
      const match = block.match(new RegExp('^\\s*(?:' + names + '):[ \\t]*(.*(?:\\n(?![ \\t]*[\\p{L}-]+:)[ \\t]*\\S.*)*)', 'imu'));
      return match ? match[1].replace(/\s+/g, ' ').trim() : '';
    };
    const from = field('von|from');
    if (!from) {
      return null;
    }
    const htmlStart = mail.html.search(FORWARD_MARKER);
    return {
      from: parseAddress(from.replace(/^(.*?)\s*\[mailto:([^\]]+)\]$/, '$1 <$2>')),
      replyTo: { name: '', address: '' },
      to: field('an|to'),
      subject: field('betreff|subject'),
      headers: {},
      html: htmlStart === -1 ? '' : mail.html.slice(htmlStart),
      text: text.slice(start),
      attachments: [],
    };
  }

  /**
   * Somebody forwards a mail (often to ask if it is real): judge the sender of the
   * forwarded mail, the content is already judged as part of this mail.
   */
  function ruleForwarded(mail) {
    const inner = forwardedMail(mail);
    if (!inner || !inner.from.address) {
      return [];
    }
    return [ruleDisplayNameAddress, ruleBrand, ruleMixedScript, rulePunycode, ruleForeignDomain]
      .flatMap((rule) => rule(inner))
      .map((finding) => Object.assign({}, finding, { id: 'forwarded-' + finding.id, text: 'Weitergeleitete Mail: ' + finding.text }));
  }

  function ruleNoRecipient(mail) {
    // only judged when the complete header is known (it always has a From line)
    if (String(mail.to || '').trim() === '' && mail.headers.from && !mail.headers.to) {
      return [{ id: 'no-recipient', score: 1, text: 'Die Mail hat keinen sichtbaren Empfänger – sie ging verdeckt an viele Adressen.' }];
    }
    return [];
  }

  function rulePunycode(mail) {
    const domain = domainOf(mail.from.address);
    if (domain.split('.').some((label) => label.startsWith('xn--'))) {
      return [{ id: 'punycode-sender', score: 3, text: 'Die Absenderdomain ' + domain + ' enthält Sonderzeichen, die einer bekannten Domain zum Verwechseln ähnlich sehen können.' }];
    }
    return [];
  }

  function ruleLinks(mail) {
    const findings = [];
    const seen = new Set();
    const add = (finding) => {
      if (!seen.has(finding.id)) {
        seen.add(finding.id);
        findings.push(finding);
      }
    };
    for (const link of extractLinks(mail.html)) {
      const host = hostOf(link.href);
      if (!host) {
        continue;
      }
      const domainLike = link.text.match(/^(?:www\.)?(?:[a-z0-9-]+\.)+([a-z]{2,})(?:\/\S*)?$/i);
      const shownHost = hostOf(/^[a-z]+:\/\//i.test(link.text) ? link.text : (domainLike && COMMON_TLDS.includes(lower(domainLike[1])) ? 'https://' + link.text : ''));
      if (shownHost && !sameOwner(shownHost, host)) {
        add({ id: 'link-mismatch', score: 3, text: 'Ein Link zeigt „' + link.text + '“ an, führt aber zu ' + host + '.' });
      }
      if (/%[0-9a-f]{2}/i.test(String(link.href).split(/[/?#]/)[2] || '')) {
        add({ id: 'link-encoded', score: 3, text: 'Ein Link versteckt seine Adresse hinter Prozent-Codes (' + host + ') – das macht kein seriöser Absender.' });
      }
      if (isIpAddress(host)) {
        add({ id: 'link-ip', score: 3, text: 'Ein Link führt direkt zu einer IP-Adresse (' + host + ') statt zu einer Domain.' });
      }
      if (host.split('.').some((label) => label.startsWith('xn--'))) {
        add({ id: 'link-punycode', score: 3, text: 'Ein Link führt zu ' + host + ' – eine Domain mit Sonderzeichen, die eine bekannte Adresse nachahmen kann.' });
      }
      if (FREE_HOSTING.some((service) => host === service || host.endsWith('.' + service)) || /(^|\.)s3[.-]([a-z0-9-]+\.)?amazonaws\.com$/.test(host)) {
        add({ id: 'link-hosting', score: 2, text: 'Ein Link führt zu ' + host + ' – einem Dienst, auf dem jeder kostenlos Seiten oder Weiterleitungen anlegen kann.' });
      }
      if (SHORTENERS.includes(baseDomain(host)) || SHORTENERS.includes(host)) {
        add({ id: 'link-shortener', score: 1, text: 'Ein Link ist über einen Kurz-URL-Dienst (' + host + ') versteckt.' });
      }
    }
    return findings;
  }

  function ruleAttachments(mail) {
    const findings = [];
    for (const attachment of mail.attachments) {
      const name = lower(attachment.name);
      const parts = name.split('.');
      const extension = parts.length > 1 ? parts[parts.length - 1] : '';
      const previous = parts.length > 2 ? parts[parts.length - 2] : '';
      if (DANGEROUS_EXTENSIONS.includes(extension) && ['pdf', 'doc', 'docx', 'xls', 'xlsx', 'jpg', 'png', 'txt'].includes(previous)) {
        findings.push({ id: 'attachment-double', score: 4, text: 'Der Anhang „' + attachment.name + '“ tarnt sich mit einer doppelten Dateiendung.' });
      } else if (DANGEROUS_EXTENSIONS.includes(extension)) {
        findings.push({ id: 'attachment-dangerous', score: 3, text: 'Der Anhang „' + attachment.name + '“ kann beim Öffnen Programme oder Webseiten ausführen.' });
      } else if (ARCHIVE_EXTENSIONS.includes(extension)) {
        findings.push({ id: 'attachment-archive', score: 1, text: 'Der Anhang „' + attachment.name + '“ ist ein Archiv – darin können Schadprogramme versteckt sein.' });
      }
    }
    return findings;
  }

  /** Logo or pictures loaded from Wikipedia, imgur & Co. instead of the company's own server. */
  function ruleForeignImages(mail) {
    const pattern = /<img\b[^>]*?\bsrc\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/gi;
    for (const match of mail.html.matchAll(pattern)) {
      const host = hostOf(match[1] || match[2] || match[3]);
      if (host && FOREIGN_IMAGE_HOSTS.some((service) => host === service || host.endsWith('.' + service))) {
        return [{ id: 'image-foreign-host', score: 2, text: 'Bilder bzw. das Logo kommen von ' + host + ' – Firmen laden ihr Logo nicht aus der Wikipedia oder von Bilderdiensten.' }];
      }
    }
    return [];
  }

  /**
   * Mass mail from a domain that is only a mailing service name ("news-service.net"): address dealers send
   * advertising for others that way; companies send from their own name.
   */
  function ruleGenericSenderDomain(mail) {
    const domain = domainOf(mail.from.address);
    const base = baseDomain(domain);
    const name = base.split('.')[0];
    const words = name.split(/[-_0-9]+/).filter(Boolean);
    const massMail = mail.headers['list-unsubscribe'] || MASS_MAIL_MARKERS.test(mail.text + ' ' + mail.html);
    if (!massMail || words.length === 0 || !words.every((word) => GENERIC_DOMAIN_WORDS.includes(word))) {
      return [];
    }
    const findings = [{ id: 'generic-sender-domain', score: 3, text: 'Die Werbung kommt von ' + base + ' – das ist ein allgemeiner Versanddienst, kein Firmenname. So verschicken Adresshändler Werbung im Auftrag anderer.' }];
    const nameWords = lower(mail.from.name).split(/[^\p{L}]+/u);
    if (nameWords.some((word) => SLOGAN_NAME_WORDS.includes(word) || SLOGAN_NAME_WORDS.some((slogan) => word.endsWith(slogan) && word.length > slogan.length + 3))) {
      findings.push({ id: 'slogan-sender-name', score: 2, text: 'Als Absender steht der Werbespruch „' + mail.from.name + '“ statt eines Firmennamens.' });
    }
    const text = lower(mail.subject + ' ' + visibleText(mail));
    const lead = LEAD_PHRASES.filter((phrase) => text.includes(phrase));
    if (lead.length) {
      findings.push({ id: 'lead-advertising', score: 2, text: 'Typische Kaltakquise: „' + lead.slice(0, 2).join('“, „') + '“.' });
    }
    return findings;
  }

  /** A ticket or case number as sender name instead of a person or company: "Ticket Nr. 82742***91375". */
  function ruleTicketSenderName(mail) {
    if (!TICKET_NAME.test(String(mail.from.name))) {
      return [];
    }
    return [{ id: 'ticket-sender-name', score: 3, text: 'Als Absender steht nur eine Vorgangsnummer („' + mail.from.name + '“) – echte Firmen nennen ihren Namen.' }];
  }

  /**
   * The mail names another company's address as contact ("Schreiben Sie uns an contact@eb.de"), but comes from
   * an unrelated domain (hyanusconsulting.com): somebody poses as that company.
   */
  function ruleContactOtherDomain(mail) {
    const sender = baseDomain(domainOf(mail.from.address));
    if (!sender || belongsTo(sender, FREEMAIL)) {
      return [];
    }
    const contacts = [...String(mail.html).matchAll(/href\s*=\s*["']mailto:([^"'?]+)/gi)].map((match) => lower(match[1].trim()))
      .filter((address) => address.includes('@'));
    if (contacts.length === 0 || contacts.some((address) => baseDomain(domainOf(address)) === sender)) {
      return [];
    }
    const other = contacts.find((address) => !belongsTo(domainOf(address), FREEMAIL));
    if (!other) {
      return [];
    }
    return [{ id: 'contact-other-domain', score: 2, text: 'Als Kontakt nennt die Mail ' + other + ', sie kommt aber von ' + sender + '.' }];
  }

  function rulePressure(mail) {
    const text = lower(mail.subject + ' ' + mail.text + ' ' + stripTags(mail.html));
    const found = PRESSURE_PHRASES.filter((phrase) => text.includes(phrase));
    if (found.length === 0) {
      return [];
    }
    return [{ id: 'pressure', score: Math.min(found.length, 3), text: 'Die Mail baut Druck auf („' + found.slice(0, 3).join('“, „') + '“).' }];
  }

  const RULES = [ruleAuthentication, ruleDisplayNameAddress, ruleBrand, ruleMixedScript, ruleReplyTo, ruleOtherRecipient, ruleNoRecipient, ruleHiddenCharacters, ruleForwarded, rulePunycode, ruleForeignDomain, ruleRecipient, ruleMassMail, ruleLinks, ruleAttachments, ruleForeignImages, ruleGenericSenderDomain, ruleTicketSenderName, ruleContactOtherDomain, rulePressure, ruleSpamWords];

  /**
   * @param {object} mail { from, replyTo, to, subject, headers, html, text, attachments }
   * @param {object} options { threshold, trustedDomains }
   */
  function analyze(mail, options) {
    const settings = Object.assign({ threshold: 5, trustedDomains: [] }, options || {});
    const normalized = {
      from: mail.from && typeof mail.from === 'object' ? mail.from : parseAddress(mail.from),
      replyTo: mail.replyTo && typeof mail.replyTo === 'object' ? mail.replyTo : parseAddress(mail.replyTo),
      subject: String(mail.subject || ''),
      to: String(mail.to || ''),
      headers: mail.headers || {},
      html: String(mail.html || ''),
      text: String(mail.text || ''),
      attachments: mail.attachments || [],
    };
    if (isTrusted(domainOf(normalized.from.address), settings.trustedDomains)) {
      return { score: 0, level: 'ok', findings: [], trusted: true };
    }
    const findings = RULES.flatMap((rule) => rule(normalized));
    const score = findings.reduce((sum, finding) => sum + finding.score, 0);
    const level = score >= settings.threshold ? 'phishing' : (score >= Math.ceil(settings.threshold / 2) ? 'warning' : 'ok');
    return { score, level, findings, trusted: false };
  }

  const api = { forwardedMail, analyze, parseAddress, domainOf, hostOf, baseDomain, extractLinks, authenticationResults, fold, mixedScriptWords, BRANDS };
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = api;
  } else {
    root.PhishingRules = api;
  }
})(typeof globalThis !== 'undefined' ? globalThis : this);
