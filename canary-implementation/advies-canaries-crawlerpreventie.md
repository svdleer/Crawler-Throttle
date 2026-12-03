# Technisch advies: canaries en crawlerpreventie voor Digistad

## Doel en uitgangspunten

Dit document beschrijft hoe Digistad geautomatiseerde crawlers kan herkennen, bewijs kan vastleggen en daarna gecontroleerd kan blokkeren. De aanpak is bedoeld voor crawlers die interne indexen volgen, User-Agents roteren en grote hoeveelheden webpagina's of afbeeldingen opvragen.

De kern bestaat uit drie onderdelen:

1. **selectieve canaries** voor onbekende of verdachte clients;
2. **gedragsanalyse** van de requests die daarop volgen;
3. **gecontroleerde handhaving** via crawler-guard, Nginx, de lokale firewall en Cloudflare.

Een canary is een verdedigingsmechanisme en geen aanval. Gebruik daarom geen exploits, beschadigde bestanden, malware, oneindige redirectlussen of andere technieken die schade kunnen veroorzaken of eigen servercapaciteit verspillen.

## Belangrijk: bekende crawlers krijgen geen canary

Bekende en toegestane crawlers moeten vóór de canarylogica worden uitgesloten. Zij mogen de canary niet ontvangen en kunnen door een canary-hit dus ook nooit worden geblokkeerd.

De uitsluiting moet gebaseerd zijn op betrouwbare kenmerken, niet alleen op een User-Agent. Een User-Agent kan iedereen vervalsen.

Gebruik in deze volgorde:

1. Cloudflare-verificatie, bijvoorbeeld een geverifieerde botcategorie;
2. officiële bron-IP-lijsten van Google, Bing, Meta en andere expliciet toegestane diensten;
3. bestaande kantoor-, Plesk-, interne en bekende-goed-lijsten;
4. eventueel reverse-DNS plus forward-DNS-validatie voor een crawler die daarvoor in aanmerking komt;
5. een expliciete applicatie- of partnerallowlist.

De bestaande Digistad-lijsten zijn hierbij het uitgangspunt:

```text
/etc/nginx/google-special-crawlers.conf
/etc/nginx/facebook-crawlers.conf
/etc/nginx/known-good-bots.conf
/etc/nginx/office-exceptions.conf
/etc/nginx/plesk-trusted-ips.conf
/etc/crawler-guard/internal-exceptions.conf
```

Een betrouwbare crawler krijgt deze behandeling:

```text
trusted/verified client
  → geen canary in HTML of afbeeldingslijst
  → geen canary-event
  → geen canary-score
  → geen blokkade op basis van de canarylaag
```

Een bekende crawler die toch rechtstreeks een oude canary-URL opvraagt, wordt alleen geregistreerd als `allowlisted_canary_request`. Dat event mag nooit automatisch tot een blokkade leiden.

Sociale previewdiensten en beveiligingsscanners moeten apart worden beoordeeld. Een generieke `bot`-User-Agent is geen betrouwbare allowlist en ook geen betrouwbare blockregel.

## Blockscope van de huidige Kingsoft-blokkade

Voor de Kingsoft-bron zijn drie mogelijke scopes:

1. **Eén IP-adres: `104.250.53.23`**
   - kleinste kans op nevenschade;
   - geschikt wanneer één bron overtuigend is vastgesteld.

2. **Prefix: `104.250.52.0/22`**
   - bevat 1.024 IPv4-adressen;
   - kan ook andere Kingsoft-klanten of cloudworkloads raken.

3. **Het volledige AS137280**
   - omvat meerdere veranderlijke prefixes;
   - blokkeert alle verkeer dat vanuit dit ASN komt;
   - moet alleen worden gebruikt wanneer de brede impact is geaccepteerd.

De gekozen productie-scope is het volledige AS137280. Dat is een brede blokkade en moet als zodanig in het wijzigingsregister worden vastgelegd.

## Wat is een canary?

Een canary is een unieke, onschadelijke URL die niet in de normale navigatie, sitemap of RSS staat. De URL wordt alleen aan een **niet-vertrouwde client** meegegeven. Een crawler die HTML analyseert en automatisch alle gevonden links of afbeeldingen opvraagt, kan daardoor worden herkend.

Voorbeeld:

```text
/__canary/7f3c9e1f2a4b/image.webp
```

De token moet:

- cryptografisch willekeurig zijn;
- kort geldig zijn, bijvoorbeeld 15 tot 60 minuten;
- aan host, sessie of pagina-id kunnen worden gekoppeld;
- niet herbruikbaar zijn nadat hij is verbruikt;
- geen inhoud van een echte fotograaf of andere rechthebbende bevatten.

De canary mag uitsluitend worden aangeboden aan clients die niet op de allowlist staan. Plaats hem niet in:

- `robots.txt`;
- een sitemap;
- RSS-feeds;
- normale publieke navigatie;
- een algemene statische stylesheet of JavaScriptbundle.

Anders krijgt iedere crawler en iedere zoekmachine dezelfde canary, waardoor de canary geen onderscheidend signaal meer is.

## Technische canary-respons

De canary moet vóór PHP, Laravel, WordPress en MariaDB worden afgehandeld. Gebruik een statisch bestand of een vaste `204 No Content`-respons.

Aanbevolen headers:

```http
Cache-Control: no-store, private
X-Robots-Tag: noindex, nofollow, noarchive
X-Content-Type-Options: nosniff
```

Gebruik geen oneindige redirects en genereer geen onbeperkte reeks nieuwe URL's. De canary moet goedkoop, begrensd en eenvoudig te verwijderen zijn.

Een canary-hit bewijst alleen dat een client de URL heeft opgevraagd. Hij bewijst niet zelfstandig:

- wie de client bestuurt;
- dat een afbeelding is gekopieerd;
- dat de client dezelfde partij is als de partij die een claim heeft verstuurd;
- dat sprake is van een auteursrechtinbreuk.

## Hoe de canary tot een blokkade kan leiden

Een canary-hit moet een **signaal** zijn, geen onmiddellijke permanente blokkade. Combineer de hit met andere kenmerken over een kort tijdvenster.

Een sterke verdachte kandidaat voldoet bijvoorbeeld aan:

```text
niet-vertrouwde client
+ canary-hit
+ minstens 5 image- of image-conversion-requests in 10 minuten
+ minstens 3 verschillende User-Agents
+ minstens 2 duidelijk verouderde of onderling inconsistente browserprofielen
+ interne index-, RSS- of sitemapnavigatie
+ geen geldige sessie of browsercookie waar die voor de canary vereist was
```

De score kan bijvoorbeeld zo worden opgebouwd:

| Signaal | Score |
|---|---:|
| canary-hit door niet-allowlisted client | +8 |
| tweede canary-hit binnen de geldigheidsduur | +4 |
| minstens 3 User-Agents in 10 minuten | +3 |
| minstens 5 image-requests in 10 minuten | +2 |
| geen referer of uitsluitend kunstmatige interne referer | +1 |
| directe sitemap/RSS/indexreeks | +2 |
| betrouwbare allowlist of Cloudflare-verificatie | **altijd uitsluiten** |
| residential/shared-access classificatie | **geen permanente blokkade** |

Voorgestelde acties:

| Score | Actie |
|---:|---|
| 0–5 | alleen rapporteren |
| 6–9 | image-rate-limit, bijvoorbeeld `1r/m` of `429` |
| 10–13 | HTML- of sessierequest via Cloudflare Managed Challenge laten lopen |
| 14+ | tijdelijke IP-blokkade, bijvoorbeeld één uur |
| herhaling | permanente blokkade via ipset en Cloudflare |

De drempels zijn beleidsinstellingen. Begin met report-only en controleer minstens 24 tot 72 uur op false positives voordat nieuwe automatische blokkades worden ingeschakeld.

## Waarom bekende crawlers buiten de canary moeten blijven

Bekende crawlers kunnen legitieme functies vervullen, zoals zoeken, sociale previews, nieuwsindexering of partnerintegraties. Als zij de canary krijgen, ontstaat ruis en kunnen zij ten onrechte als verdacht worden aangemerkt.

De programmeur moet daarom één centrale beslissing gebruiken:

```python
canary_eligible = not trusted_ip and not verified_bot and not allowlisted_service
```

Alle onderdelen moeten dezelfde beslissing gebruiken:

- HTML- of template-injectie;
- Nginx-canaryroute;
- crawler-guard-eventverwerking;
- scoreberekening;
- Cloudflare-challenge;
- tijdelijke en permanente blokkade.

Laat geen tweede, afwijkende User-Agentcheck in een andere laag ontstaan. Dat zou ertoe kunnen leiden dat een bekende crawler geen canary in de pagina krijgt, maar toch door een losse Nginx-regel wordt geblokkeerd.

## Koppeling met crawler-guard

De bestaande crawler-guard bevat al de belangrijkste handhavingslagen:

- `light_monitor.py` leest accesslogs;
- `crawler_control.py` beheert beleid en gebeurtenissen;
- `fast_block.py` verzorgt de snelle firewallroute;
- `pressure_429.py` synchroniseert ipsets;
- `/etc/crawler-guard/hard-block.list` bevat permanente handmatige blokkades;
- Cloudflare bevat beheerde blockregels en toegangsregels.

Voeg voor canaries een aparte eventstroom toe. Gebruik bijvoorbeeld:

```text
/var/lib/crawler-guard/state/canary-events.ndjson
```

Voorbeeld van een event:

```json
{
  "event_id": "sha256:...",
  "at": "2026-11-16T12:00:00+01:00",
  "type": "canary_hit",
  "allowlist_status": "not_allowlisted",
  "ip": "104.250.53.23",
  "host": "www.sliedrecht.net",
  "path": "/__canary/7f3c9e1f2a4b/image.webp",
  "referer": "https://www.sliedrecht.net/straten",
  "user_agent": "...",
  "token_id": "7f3c9e1f2a4b",
  "score": 8,
  "action": "report"
}
```

### API-eisen

Als de programmeur de bestaande crawler-guard-API gebruikt, moet de canaryactie lokaal en idempotent zijn:

```text
POST http://127.0.0.1:9187/canary-event
```

De API moet:

- alleen via loopback of een bestaande beheerde kantoorroute bereikbaar zijn;
- een authenticatie- of HMAC-header controleren;
- `event_id` gebruiken om dubbele events te negeren;
- eerst een event opslaan en pas daarna beleid uitvoeren;
- geen willekeurige IP, prefix of Cloudflare-regel accepteren vanuit de requestbody;
- alleen een vooraf gedefinieerde actie kunnen starten: `report`, `throttle`, `challenge` of `block`;
- alle acties naar `events.ndjson` schrijven;
- een rollback- of removeactie ondersteunen;
- nooit zelf een publiek firewallcommando uitvoeren op basis van ongeschoonde input.

Aanbevolen flow:

```text
1. Niet-allowlisted client krijgt een unieke canary.
2. Client vraagt de canary op.
3. Nginx registreert de hit zonder PHP te starten.
4. De detector normaliseert IP, host, token, referer en User-Agent.
5. De detector controleert allowlists en verified-botstatus opnieuw.
6. De detector combineert de hit met rate, URLdiversiteit en User-Agentrotatie.
7. De score wordt in canary-events.ndjson opgeslagen.
8. Alleen de beleidsdrempel bepaalt throttle, challenge of block.
9. Herhaling kan een tijdelijke actie naar permanent promoveren.
```

Een tweede hit mag geen tweede Cloudflare-regel of onbeperkte lijstgroei veroorzaken.

## Nginx-laag

De canaryroute moet vóór PHP worden afgehandeld. De imagebescherming moet:

- image-extensies en image-conversion-paden herkennen;
- trusted en verified clients overslaan;
- een aparte rate-limitzone gebruiken;
- normale browserrequests niet blokkeren;
- na overschrijding `403` of `429` geven;
- geen oneindige redirects maken;
- niet op één losse User-Agent vertrouwen.

Een `deny`-regel is een handhavingslaag, geen gedragsdetector. De crawler-guard moet de centrale beleidsbeslissing blijven nemen. Vanuit die beslissing worden ipset, Nginx en Cloudflare beheerd.

## Cloudflare-laag

Cloudflare kan een verdachte HTML- of sessierequest een Managed Challenge geven. Een challenge op een rechtstreeks image-request is minder betrouwbaar: de browser verwacht een afbeelding, maar krijgt een HTML-uitdaging.

Gebruik daarom deze volgorde:

```text
verdachte HTML-/sessierequest
  → Managed Challenge
  → clearance-cookie bij geslaagde browser
  → afbeeldingen toestaan

verdachte directe image-request
  → 403 of 429
```

Een permanente Cloudflare-blokkade moet per zone worden gecontroleerd. De actieve productieconfiguratie bevat twaalf actieve zones. De huidige brede blokkade gebruikt per zone een IP Access Rule voor `AS137280`, zodat ook toekomstige prefixes van het ASN worden geraakt.

## Wat niet doen

Gebruik geen:

- oneindige redirectlussen;
- onbeperkt dynamisch gegenereerde URL's;
- beschadigde of kwaadaardige afbeeldingsbestanden;
- JavaScript-exploits, canvastrucs of browseraanvallen;
- callbacks naar onbekende externe servers;
- publieke API's waarmee een crawler zelf een firewallactie kan starten;
- permanente blokkade op uitsluitend een User-Agent;
- automatische blokkade van verified of allowlisted crawlers;
- brede ASN-blokkade zonder expliciete beleidskeuze.

Deze technieken kunnen eigen servercapaciteit kosten, normale bezoekers raken en de bewijswaarde van het onderzoek verminderen.

## Privacy en bewijswaarde

Leg in het privacy- en beveiligingsbeleid vast:

- waarom de canary wordt gebruikt;
- waarom bekende crawlers worden uitgesloten;
- welke gegevens worden opgeslagen;
- hoe lang events worden bewaard;
- wie toegang heeft tot de rapporten;
- wanneer IP- en User-Agentgegevens worden verwijderd.

Een canary-hit, referer en ASN zijn technische aanwijzingen. Ze bewijzen niet zelfstandig dat een partij een afbeelding heeft gekopieerd, commercieel heeft gebruikt of juridisch aansprakelijk is.

## Implementatievolgorde

1. Maak de allowlistbeslissing centraal en test die met bekende Google-, Bing-, Meta-, kantoor- en partnerrequests.
2. Voeg de canary toe in report-only modus voor niet-allowlisted clients.
3. Meet canary-hits, referers, User-Agents en requestgedrag 24 tot 72 uur.
4. Controleer false positives bij zoekmachines, sociale platforms, beveiligingsscanners en linkcheckers.
5. Voeg alleen verdachte imageclients toe aan de tijdelijke image-blockroute.
6. Promoveer herhaalde patronen naar ipset en Cloudflare.
7. Bewaar UTC-tijd, lokale tijd, host, URL, referer, User-Agent, ASN, allowliststatus, score en actie.
8. Test rollback door één testevent terug te draaien in de lokale firewall, Nginx en elke relevante Cloudflare-zone.

## Uitgevoerde AS137280-blokkade

De gekozen scope is het volledige AS137280. Op Digistad is de actuele RIPEstat-snapshot van 16 november 2026 verwerkt. Die snapshot bevat 21 prefixes: 18 IPv4-prefixen en 3 IPv6-prefixen.

De blokkade is als volgt toegepast:

- de prefixes staan in `/etc/crawler-guard/hard-block.list`;
- de prefixes zijn in `crawlerguard-v4` en `crawlerguard-v6` geladen;
- iptables/ip6tables laten de sets op kernel-niveau vallen;
- Nginx bevat een globale `deny`-include voor dezelfde snapshot;
- alle twaalf actieve Cloudflare-zones hebben een permanente IP Access Rule voor `AS137280`;
- de Cloudflare-ASN-regel blokkeert ook toekomstige prefixes die AS137280 aankondigt, zolang de request via Cloudflare binnenkomt.

De lokale firewall en Nginx werken met de prefix-snapshot. Zij volgen toekomstige BGP-wijzigingen niet automatisch. De Cloudflare-ASN-regel doet dat wel. Als de lokale lagen volledig dynamisch gelijk moeten lopen met BGP, is een periodieke, gecontroleerde RIPEstat-synchronisatie nodig.
