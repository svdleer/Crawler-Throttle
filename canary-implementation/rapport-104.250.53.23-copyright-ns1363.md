# Onderzoeksrapport verdachte crawler

## Dossier

- **Dossier:** NS1363
- **Claimende partij volgens de e-mail:** ANP, `fairlicensing@anp.nl`
- **Betrokken website:** `sliedrecht.net` op Digistad
- **Verdachte bron-IP:** `104.250.53.23`
- **ASN:** `AS137280`
- **Netwerkhouder:** Kingsoft Cloud Corporation Limited, `KSYUNGLOBAL-AS-AP`
- **Relevant aangekondigd prefix:** `104.250.52.0/22`
- **Rapportdatum:** 16 november 2026

## Samenvatting

De bron `104.250.53.23` vertoonde in de beschikbare Digisteden-logs een grootschalige, systematische crawl. De bron vroeg niet alleen de drie URL's uit het ANP-dossier op, maar bezocht in totaal **7.321 verschillende URL-paden** met **46.836 requests**.

De crawl liep van **4 november 2026 08:47:33 CET** tot **14 november 2026 11:10:03 CET**. Van de requests had **99,84% een interne referer**. Er waren geen externe referers. De eerste requests gingen naar de homepage, straat- en wijkindexen, `sitemap.xml` en RSS-feeds. Daarna volgden straatpagina's, gerelateerde pagina's, trefwoordpagina's, nieuwsartikelen en agenda-inhoud.

Dit patroon past bij een crawler die interne navigatie, indexen, RSS en sitemapstructuren volgt. Het patroon is niet willekeurig. De logs bewijzen niet wie de crawler beheerde en koppelen het IP niet rechtstreeks aan Copyright Agent of ANP.

## Bron en methode

De analyse gebruikte alle huidige en geroteerde accesslogs onder:

```text
/home/httpd/vhosts/digisteden.nl/logs/*
```

Daarbij zijn ook gecomprimeerde `.gz`-bestanden meegenomen. De analyse:

- filterde op bron-IP `104.250.53.23`;
- sorteerde requests chronologisch;
- analyseerde URL-paden, statuscodes, referers en User-Agents;
- groepeerde URL's naar sitegedeelte;
- controleerde de drie URL's uit het dossier NS1363 afzonderlijk;
- gebruikte RDAP/RIPEstat-gegevens voor ASN- en netwerkduiding.

De analyse was rapportage-only. Er zijn voor dit onderzoek geen IP-blokkades, Cloudflare-regels, Nginx-regels of databasewijzigingen uitgevoerd.

## Verkeersomvang

| Kenmerk | Resultaat |
|---|---:|
| Totaal aantal requests | 46.836 |
| Unieke URL-paden | 7.321 |
| Eerste request | 4 nov 2026, 08:47:33 CET |
| Laatste request | 14 nov 2026, 11:10:03 CET |
| HTTP 200 | 45.176 |
| HTTP 404 | 1.272 |
| HTTP 301 | 177 |
| HTTP 302 | 25 |
| HTTP 503 | 186 |
| Interne referer | 46.762, 99,84% |
| Externe referer | 0 |
| Ontbrekende referer | 74 |

De bron bezocht gemiddeld ongeveer 4.600 requests per dag. Het verkeer was verspreid over ruim tien dagen, met veel herhaalde URL's en een grote URLdekking.

## Eerste crawlvolgorde

De eerste requests laten de gekozen navigatiestrategie zien:

```text
/
/straten
/wijken
/sitemap.xml
/rss/agenda
/rss/nieuws/christelijk
/rss/nieuws/ondernemend
/rss/nieuws/sport
/rss/nieuws/politie-en-brandweer
/rss/nieuws
/lezersbijdragen
/adverteren
/wie-zijn-wij
/cookiebeleid
/disclaimer
/privacyverklaring
```

Daarna volgden onder meer:

```text
/straten/zeeldraaier
/straten/wilgenhof
/straten/wieldraaier
/straten/weresteijn
/straten/weberstraat
/buurten/benedenveer
/adressen/3867/m-v-internationaltrading-b-v
```

De referers bevestigen dit patroon. Veel requests kwamen via:

- `https://www.sliedrecht.net/straten`;
- de homepage;
- trefwoordpagina's zoals `sinterklaas`, `schaken`, `volleybal`, `a15` en `burgemeester`;
- straatpagina's en gerelateerde-contentpagina's.

Voorbeelden van opeenvolgende interne navigatie:

```text
/straten/weresteijn
→ /straten/weberstraat

/straten/weberstraat
→ /adressen/3867/m-v-internationaltrading-b-v

/wijken
→ /sitemap.xml

/sitemap.xml
→ /rss/agenda
```

De nieuws-ID's liepen niet simpelweg oplopend. In de chronologische reeks waren er 13.932 stijgende en 6.181 dalende overgangen. Dat past bij het volgen van verschillende indexen, tags en gerelateerde-contentlijsten, niet bij één numerieke ID-scan.

## URLverdeling

| Sitegedeelte | Requests |
|---|---:|
| Nieuws | 20.412 |
| Overige pagina's, waaronder trefwoorden en algemene routes | 15.158 |
| Straatpagina's | 5.009 |
| Agenda | 3.234 |
| Adressen/bedrijven | 2.147 |
| RSS | 305 |
| Buurten | 387 |
| Homepage | 148 |
| Afbeeldingspaden | 36 |

De crawl was dus vooral gericht op HTML- en contentpagina's. Slechts **36 requests** betroffen herkenbare afbeeldingspaden. Het was geen crawler die uitsluitend afbeeldingen downloadde.

## User-Agentgedrag

De bron gebruikte ongeveer twintig verschillende, vaak zeer oude User-Agent-strings. Voorbeelden:

- Internet Explorer 6;
- Internet Explorer 8;
- Chrome 1 tot en met 7;
- Firefox 2.0 en Firefox 3.1 beta;
- Safari 3 tot en met 5;
- oude Chromium-versies;
- Baidu Browser;
- QIHU 360SE.

De User-Agent wisselde tijdens de crawl en werd daarna hergebruikt. Die combinatie van één IP, duizenden URL's, interne referers en snel wisselende verouderde browserprofielen is sterk geautomatiseerd gedrag. Een User-Agent is op zichzelf geen identiteitsbewijs, omdat hij eenvoudig te vervalsen is.

## De drie URL's uit dossier NS1363

### 1. Belastingaangifte 2022

```text
/nieuws/86714/hulp-bij-invullen-belastingaangifte-2022
```

Voor `104.250.53.23`:

- **5 requests**;
- eerste: 5 november 2026, 14:27:43 CET;
- laatste: 11 november 2026, 15:54:04 CET;
- alle responses: HTTP 200;
- vijf verschillende User-Agent-profielen in deze vijf requests.

### 2. Sliedrecht Sport / TeamNL Beach Tour

```text
/nieuws/25140/sliedrecht-sport-host-premiere-teamnl-beach-tour
```

Voor `104.250.53.23`:

- **9 requests**;
- eerste: 5 november 2026, 05:34:39 CET;
- laatste: 14 november 2026, 04:49:35 CET;
- alle responses: HTTP 200;
- meerdere verschillende oude User-Agent-profielen.

### 3. Documentscan gemeentewinkel

```text
/nieuws/815/2019-02-13-4238-documentscan-tegen-misbruik-in-gebruik-in-gemeentewinkel
```

Voor `104.250.53.23` zijn in de definitieve analyse **geen requests** gevonden.

### Dossierdatum 11 november

Op 11 november 2026, de datum van de e-mail van ANP, vroeg dit IP twee van de drie doelpagina's op:

- `86714` om 15:54:04 CET;
- `25140` om 22:58:03 CET.

De URL `815` werd die dag niet door dit IP opgevraagd. De ANP-range `93.117.220.192–93.117.220.207` kwam niet voor in de beschikbare logs.

## Netwerkduiding

`104.250.53.23` valt binnen:

```text
104.250.52.0/22
```

Dit prefix wordt volgens de geraadpleegde routinginformatie door `AS137280` georiginated. Het ASN bevat meerdere andere aangekondigde prefixes, maar binnen de drie doel-URL's is `104.250.53.23` de enige gevonden bezoeker uit AS137280.

ASN- of prefixinformatie bewijst niet dat Kingsoft Cloud, Copyright Agent of ANP zelf de crawler beheerde. Cloudproviders kunnen infrastructuur leveren aan uiteenlopende klanten.

## Beoordeling

De sterkste technische conclusies zijn:

1. `104.250.53.23` voerde een omvangrijke geautomatiseerde sitecrawl uit.
2. De crawler volgde aantoonbaar interne navigatie en indexstructuren.
3. De crawler gebruikte een roterende verzameling onwaarschijnlijke, verouderde User-Agents.
4. De crawl richtte zich hoofdzakelijk op HTML- en contentpagina's, niet uitsluitend op afbeeldingen.
5. De crawler bezocht twee van de drie URL's uit dossier NS1363, maar niet de documentscan-URL `815`.
6. De beschikbare logs koppelen de bron niet rechtstreeks aan Copyright Agent, Visual Rights Group of ANP.
7. De ANP-IP-range is in de beschikbare logs niet als bron van deze requests aangetroffen.

De combinatie van URLstructuur, interne referers, crawlvolgorde en User-Agentrotatie is sterk bewijs voor geautomatiseerde verzameling van sitecontent. Zij bewijst op zichzelf niet dat content is gedownload, gekopieerd, commercieel gebruikt of dat de bron juridisch dezelfde partij is als de partij die de claim verstuurde.

## Bewaard bronmateriaal

Op Digistad staan de onderliggende rapporten:

```text
/var/lib/crawler-guard/reports/kingsoft-104.250.53.23-all-urls.json
/var/lib/crawler-guard/reports/kingsoft-104.250.53.23-all-urls.csv
/var/lib/crawler-guard/reports/kingsoft-104.250.53.23-sequence.json
/var/lib/crawler-guard/reports/sliedrecht-copyright-urls-final.json
/var/lib/crawler-guard/reports/sliedrecht-copyright-urls-asn.json
```

Deze bestanden bevatten de requestpaden, timestamps, statuscodes, referers, User-Agents en ASN-verrijking die aan dit rapport ten grondslag liggen.
