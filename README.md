# Phishing-Check für Thunderbird

Prüft eingehende Mails mit einfachen Regeln, markiert Verdachtsfälle mit dem
Schlagwort **Phishing-Verdacht** und zeigt die Gründe als Hinweis über der Mail.

## Regeln (Punkte)

| Regel | Punkte |
|---|---|
| DMARC fehlgeschlagen | 4 |
| SPF fail/softfail, DKIM fail | je 2 |
| Absender gar nicht überprüfbar (SPF none, kein DKIM) | 1 |
| Anzeigename enthält eine andere Mailadresse | 3 |
| Anzeigename nennt eine Marke (PayPal, Sparkasse, DHL …), Domain gehört nicht dazu | 4 |
| Absenderdomain enthält eine Marke, gehört aber nicht dazu | 4 |
| Betreff nennt eine Marke, Domain gehört nicht dazu | 3 |
| Mail tritt im Titel oder ganz oben (Logo) als Marke auf, Domain gehört nicht dazu | 3 |
| Getarnte Buchstaben aus anderen Alphabeten in Name oder Betreff („Веѕtätіgυng“) | 4 |
| Unsichtbare Zeichen mitten in Wörtern (mindestens 3 Wörter) | 3 |
| Deutschsprachige Mail von ungewöhnlicher Länderdomain (.jp, .com.br …) | 2 |
| Anrede mit der Mailadresse statt dem Namen | 2 |
| Anfang der Mailadresse kleingeschrieben als Name („…, mario“, „Guten Abend mario,“, „Hallo, mario“) | 2 |
| Reply-To geht an eine andere Domain | 2 |
| Firmenabsender, Antworten gehen aber an eine Freemail-Adresse (gmail, gmx …) | 3 |
| Mail ist an jemand anderen adressiert, keine Mailingliste (verdeckte Kopie einer Massenmail) | 2 |
| Kein sichtbarer Empfänger (verdeckt an viele verschickt) | 1 |
| Absenderdomain in Punycode (xn--) | 3 |
| Link-Text zeigt andere Domain als das Ziel | 3 |
| Link auf IP-Adresse / Punycode-Domain / Adresse in Prozent-Codes (`sear%63h…`) | je 3 |
| Link auf kostenloses Hosting (a.run.app, S3, share.google …) | 2 |
| Kurz-URL | 1 |
| Anhang mit doppelter Endung (rechnung.pdf.exe) | 4 |
| Ausführbarer oder HTML-Anhang | 3 |
| Archiv-Anhang | 1 |
| Druck im Text („Konto gesperrt“, „innerhalb von 24 Stunden“ …) | 1–3 |
| Newsletter ohne Abmelde-Kopfzeile (List-Unsubscribe) | 3 |
| Empfängername ist nur die Mailadresse (`"mario@…" <mario@…>`) | 2 |
| Typische Spam-Themen (Potenz, Gewinnspiel, „Fordere deinen Preis an“, Lotterie, Millionen-Spende, Krypto …) | 1–2 |
| Logo bzw. Bilder von Wikipedia, imgur & Co. statt vom eigenen Server | 2 |
| Werbung von einer Domain, die nur „Versanddienst“ heißt (news-service.net …), kein Firmenname | 3 |
| dazu typische Kaltakquise („Angebote kostenlos vergleichen“) | 2 |
| dazu ein Werbespruch als Absendername („Gratis testen“, „Rotwein-Highlights“) | 2 |
| Absendername ist nur eine Vorgangsnummer („Ticket Nr. 82742***91375“) | 3 |
| Mail nennt die Kontaktadresse einer anderen Firma (contact@eb.de), kommt aber von fremder Domain | 2 |

Marken werden auch erkannt, wenn sie mit ähnlich aussehenden Zeichen geschrieben sind
(„DoctoIib“, „Dосtо|іb“) oder durch Leerzeichen zerlegt („EL STE R“).

Bei weitergeleiteten Mails (z. B. „Ist das echt?“ von Familie oder Kollegen) wird zusätzlich
der Absender der ursprünglichen Mail aus dem Weiterleitungs-Kopf mit den Absender-Regeln geprüft
(Marke im Namen, getarnte Buchstaben, ausländische Domain …); die Hinweise beginnen dann mit
„Weitergeleitete Mail:“.

Mails über private Weiterleitungsadressen (Apple „E-Mail-Adresse verbergen“, DuckDuckGo, Firefox Relay, SimpleLogin, addy.io)
gelten als an dich adressiert.

Ab 5 Punkten (einstellbar) gilt die Mail als Phishing, ab der Hälfte erscheint ein gelber Hinweis.

## Installieren

Thunderbird → Add-ons und Themes → Zahnrad → „Add-on aus Datei installieren…“ → `phishing-check.xpi`.

Zum Entwickeln: Zahnrad → „Add-ons debuggen“ → „Temporäres Add-on laden…“ → `manifest.json`.
Die Konsole des Add-ons zeigt dort auch die Meldungen der Ordnerprüfung.

## Benutzung

- Neue Mails im Posteingang werden automatisch geprüft.
- Rechtsklick auf einen Ordner → „Ordner mit Phishing-Check prüfen“ prüft vorhandene Mails
  (markiert nur, verschiebt nichts).
- Einstellungen: Schwelle, „zusätzlich als Junk markieren“, vertrauenswürdige Domains.

## Entwicklung

```bash
npm test          # Tests (Node 20 oder neuer, keine Abhängigkeiten)
npm run build     # baut dist/phishing-check-<version>.xpi
```

### Echte Mails als Testfälle

Lege Mails, die erkannt werden sollen, als `.eml` in `Test-Emails/` ab,
Mails, die **nicht** markiert werden dürfen, in `Test-Emails/ok/`.
`npm test` prüft sie mit. Der Ordner steht in `.gitignore`, weil echte Mails
Adressen von dir und anderen enthalten. Für das Repository werden die Muster
anonymisiert in `tests/rules.test.js` nachgebaut.

## Lizenz

[Mozilla Public License 2.0](LICENSE) – wie Thunderbird selbst. Änderungen an den
Dateien dieses Add-ons müssen bei einer Weitergabe ebenfalls offengelegt werden.
