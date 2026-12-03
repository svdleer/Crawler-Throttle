# Vraag aan de developers: de server wordt periodiek erg druk

## In het kort
De Digistad-server wordt om de zoveel tijd ineens heel druk (een korte piek),
en zakt daarna vanzelf weer terug naar rustig. We hebben uitgezocht waar dat
vandaan komt. Het zijn **niet** de kwaadwillende bots (die houden we inmiddels
buiten de deur) en het zijn **ook niet** de gewone bezoekers (tijdens de drukte
komen er nauwelijks bezoekers). Het komt door **klusjes die de websites zelf op
de achtergrond uitvoeren** — vooral bij de site van dordrecht.

## Een vergelijking om het uit te leggen
Stel je een keuken voor met één kok.

- Normaal komen er af en toe bestellingen binnen: prima te doen.
- Maar er is een regel ingesteld: **elke minuut** moet de kok *alle* opgestapelde
  vaat in één keer afwassen, hoe veel het ook is.
- Elke keer moet de kok daarvoor eerst zijn handschoenen aan, de kraan opwarmen,
  spullen klaarzetten (dat kost telkens tijd), en dan pas afwassen.
- Als er veel vaat ligt, staat de kok ineens keihard te werken — dat is de piek.
  Daarna is het weer even rustig, tot de volgende minuut.

Dat "elke minuut alles in één keer doen, en steeds opnieuw opstarten" is precies
wat er op de server gebeurt met de achtergrondklusjes van de websites.

## Wat er technisch gebeurt (voor de developer)
In de crontab van o.a. `dordrecht` staat elke minuut:

```
* * * * * (cd httpdocs && .../php artisan queue:work --stop-when-empty --timeout=900) > /dev/null
```

Dus `queue:work` wordt **elke minuut opnieuw opgestart**, verwerkt alle
openstaande jobs tot de queue leeg is, en stopt weer. Elke start is een volledige
Laravel cold boot (512M memory limit). Als er jobs klaarstaan, geeft dat elke
minuut een korte maar forse piek op CPU en MySQL. Meerdere sites tegelijk
versterken dat. De load-pieken vallen samen met deze verwerking, niet met verkeer.

Daarnaast draait `newsletters:send` op elke site `everyFiveMinutes()` — allemaal
op hetzelfde 5-minuten-moment, wat opnieuw een gelijktijdige piek geeft.

## Onze vragen aan jullie
1. **Wat komt er in de wachtrij (queue) terecht?** Gebeurt er iets bij elke
   paginaweergave (bijv. bezoekers tellen, statistiek, notificaties) dat we
   kunnen bundelen of minder vaak hoeven weg te schrijven?

2. **Mag de "afwasser" blijven doorlopen in plaats van elke minuut opnieuw
   starten?** Oftewel: `queue:work` als vaste, doorlopende achtergrondprocess
   (via systemd/Supervisor) in plaats van elke minuut via cron. Dan is er geen
   opstart-kost per minuut en wordt het werk gelijkmatig verdeeld in plaats van in
   pieken. Wij kunnen dat aan onze kant inrichten, maar willen eerst weten of dat
   past bij hoe de applicatie de queue gebruikt.

3. **Kunnen zware klusjes op een aparte/lagere prioriteit?** Zodat een grote
   batch niet het gewone werk blokkeert.

4. **Moet `newsletters:send` echt elke 5 minuten?** Of kan dat minder vaak of
   gespreid over de sites, zodat ze niet allemaal tegelijk pieken?

## Wat wij al gedaan hebben (ter info)
- De "elke minuut"-taken van 5 sites startten allemaal op exact hetzelfde moment.
  We hebben die **gespreid** (elk een paar seconden later), zodat ze niet meer
  tegelijk beginnen. Dat heeft de constante drukte al flink verlaagd.
- De bescherming tegen kwaadwillende bots/scanners draait volledig (op meerdere
  niveaus). Dat is dus niet de oorzaak van deze pieken.

## Ons voorstel
Als jullie akkoord zijn, laten wij de "afwasser" (`queue:work`) **doorlopend
draaien** met automatische herstart, in plaats van elke minuut opnieuw op te
starten. Dat is waarschijnlijk de beste oplossing om de pieken glad te strijken.
Even afstemmen voordat we het live zetten, want het verandert de manier waarop de
applicatie de klusjes verwerkt.
