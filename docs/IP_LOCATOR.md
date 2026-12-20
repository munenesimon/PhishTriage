# IP Locator and offline geolocation

Optional. Everything here is **offline**: no request is ever made to any service.

## Automatic: every extracted IP
Every IP address an investigation extracts (header IPs, link hosts, each Received relay hop, and IPs found inside
attachment contents when inspection is on) is classified and located automatically. Nothing needs to be typed:
* **Links & files tab** and the **IP Locator page** (for the open investigation): one table with the address (defanged), scope,
  where it was found, country / AS, approximate city and region, and a note (not public, no record, from analysis time).
* **PDF report**: the same table. Redacted PDFs leave out private addresses.
* Lookups happen when you view or export, using the local databases currently in Settings, so investigations analysed
  before you added the databases are covered too. Without databases, the table still classifies every address.
* Only public unicast addresses are looked up, and never in a way that sends data anywhere. Coordinates are never shown
  here. Reputation lookups (AbuseIPDB, OTX) are separate and still need your confirmation on the Lookups tab.

## The IP Locator page
Paste an IPv4 or IPv6 address (spaces, defanged forms such as `8[.]8[.]8[.]8`, `[2001:db8::1]` and IPv4-mapped
`::ffff:8.8.8.8` are accepted). It shows the address scope: public, private or documentation range, loopback, link-local,
multicast, carrier-grade NAT (shared) or reserved. **Only public unicast addresses are ever looked up**; for anything else
the tab says so and does nothing more.

## Optional GeoLite2 databases
Download the MaxMind GeoLite2 **City** and/or **ASN** `.mmdb` files yourself, under MaxMind's current terms (an account
and licence key are required, attribution applies, and the terms may require you to keep the files updated: check them).
They are **not bundled or redistributed** with PhishTriage. Then either:
* Settings > *Offline IP geolocation*: paste the two file paths and press *Save paths and check* (the check confirms
  each file opens and shows when it was built), or
* set `PHISHTRIAGE_GEOIP_CITY_DB` / `PHISHTRIAGE_GEOIP_ASN_DB` (Settings take precedence). Needs the optional `geoip2` package.

## What you get, and what you do not
* Country, region, city, accuracy radius and time zone, plus the autonomous system (number and organisation).
* **No coordinates or postal code by default.** They look far more precise than they are and tempt over-reading. A
  checkbox on the IP Locator tab shows them on request, with a warning.
* When a database was built more than 30 days ago, that is stated. Locations change.
* Clear, distinct messages: not public; no database configured; configured file missing (shows the file name only, never
  the folder); not a valid database; `geoip2` not installed; address not in the database ("no record", not an error).

## In investigations
If databases are configured, public addresses and relay hops in the Indicators tab and the PDF get a short note: country
and autonomous system (for example `DE / AS64500 Example Hosting Ltd`). It is **informational only. It is never used in
scoring**, never changes the risk band, and no coordinates are stored in reports.

## Honest limits
* Geolocation of a phishing sender rarely identifies anyone. Mail usually comes from hosting providers, VPNs, proxies or
  compromised machines, so the autonomous system and organisation are more useful than the city.
* A database is a snapshot. Anycast and cloud addresses can sit anywhere.
* A missing record is "unknown", never "safe".
