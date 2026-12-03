# Veiligheidscontrole tegen scraperbotjes (digisteden.nl)

Status: alle code geschreven, Turnstile-widget aangemaakt, keys in `.env` geplaatst. Klaar voor uitrol.

## Wat het doet

De middleware `ScraperCandidateReport` detecteert verzoeken van IP-adressen die in `scraper-candidates.json` staan
(gemaakt door de crawler-guard detector elke 2 minuten).

**In rapportagemodus (`SCRAPER_CHALLENGE_MODE=report`):**
- Normale bezoekers: gewoon doorgaan, niets zichtbaar.
- Verdachte IP's: worden gelogd naar `storage/logs/scraper-challenge.log`.

**In handhavingsmodus (`SCRAPER_CHALLENGE_MODE=enforce`):**
- Normale bezoekers: gewoon doorgaan, niets zichtbaar.
- Verdachte IP's: krijgen een veiligheidscontrole-pagina:
  - Cloudflare Turnstile (interstitial).
  - Proof-of-work: SHA-256-puzzel (~1–2 seconden).
  - Browser-checks: navigator.webdriver, user-agent-mismatch, schermgrootte.
  - Honeypot: verborgen link die bots ontmast.
  - Paginabudget: na 20 pagina's zonder assets moet je opnieuw controleren.

Dit houdt scraperbotjes tegen zonder normale bezoekers lastig te vallen.

## Wie voert wat uit

| Onderdeel | Gebruiker | Taak |
|---|---|---|
| `scraper_detector.py` (systemd-service) | root | leest het toegangslogboek, schrijft `/opt/scripts/crawler-guard/state/scraper-candidates.json` |
| Kopieerstap (drop-in service) | root | zet een kopie neer in `storage/app` met eigenaar `dordrecht:psacln` |
| Laravel en PHP-FPM van digisteden.nl | `dordrecht` | leest de kopie, toont challenge aan verdachte IP's |

De website heeft geen root-rechten nodig. Root wordt alleen door de detector (systemd) gebruikt.

## Bestanden in dit pakket

- `config-scraper_challenge.php` → kopieer naar `config/scraper_challenge.php`
- `middleware-updated.php` → vervang `app/Http/Middleware/ScraperCandidateReport.php`
- `ScraperChallengeController.php` → zet in `app/Http/Controllers/`
- `scraper-challenge.blade.php` → zet in `resources/views/`
- `ScraperCandidateReport.php` → oud, kan verwijderd worden
- `README.md` → deze file

## Uitrollen

### Stap 1: Bestanden plaatsen
```bash
# In de Laravel-root van digisteden.nl:
cp config-scraper_challenge.php config/scraper_challenge.php
cp middleware-updated.php app/Http/Middleware/ScraperCandidateReport.php
cp ScraperChallengeController.php app/Http/Controllers/
cp scraper-challenge.blade.php resources/views/
```

### Stap 2: Routes toevoegen

In `routes/web.php`, voeg dit toe:
```php
use App\Http\Controllers\ScraperChallengeController;

Route::get('/scraper-challenge', [ScraperChallengeController::class, 'show']);
Route::post('/scraper-challenge/verify', [ScraperChallengeController::class, 'verify']);
```

### Stap 3: .env aanpassen

De Turnstile-keys staan al in `.env`. Zorg dat deze regels erin staan:
```
SCRAPER_CHALLENGE_MODE=report
TURNSTILE_SITE_KEY=0x4AAAAAAGbH-4TtbekSuLMm
TURNSTILE_SECRET_KEY=0x4AAAAAAGbH-_XMHJjTRnl0pUbh-ZFM03o
```

### Stap 4: Starten in rapportagemodus

Voer minstens één dag in rapportagemodus (`SCRAPER_CHALLENGE_MODE=report`) uit. Kijk in
`storage/logs/scraper-challenge.log` dat er geen redacteuren of partners in voorkomen (bijv. `185.231.19.3`).

### Stap 5: Schakelen naar handhaving (optioneel)

Als je zeker bent dat er geen valse positieven zijn, zet je `.env` op:
```
SCRAPER_CHALLENGE_MODE=enforce
```

Geen herstart of cache-clear nodig. De challenge gaat meteen live voor verdachte IP's.

## Terugdraaien

Zet `SCRAPER_CHALLENGE_MODE=off` in `.env`. Normale bezoekers zien niks, verdachte IP's worden alleen gelogd.

## Testlinks

- Rapportage-log: `storage/logs/scraper-challenge.log`
- Kandidaten-lijst (live): `storage/app/scraper-candidates.json`
- Challenge-pagina (als je een verdacht IP bent): `GET /scraper-challenge`

## Opmerkingen

- **Geen kosten:** Cloudflare Turnstile is gratis.
- **Geen sessies voor bots:** De middleware staat vóór `StartSession` zodat verdachte IP's geen sessie-cookie krijgen.
- **Config-cache:** de config wordt niet gecached, dus wijzigingen in `.env` werken direct.
- **Foutafhandeling:** alles is ingepakt in try/catch; fouten breken de website niet.
