# GeoIP

CSM uses the MaxMind GeoLite2 databases to show where an IP address is located and which network it belongs to. You supply a free MaxMind account, and CSM downloads and updates the databases itself.

## Configuration

Create a free account at [maxmind.com/en/geolite2/signup](https://www.maxmind.com/en/geolite2/signup), then set the account ID and license key:

```yaml
geoip:
  account_id: "YOUR_MAXMIND_ACCOUNT_ID"
  license_key: "YOUR_MAXMIND_LICENSE_KEY"
  editions:
    - GeoLite2-City
    - GeoLite2-ASN
  auto_update: true
  update_interval: 24h
```

You can also enter the credentials on the Settings page. A save warns about databases that are still missing. Restart CSM to download them, or run `csm update-geoip`. With `auto_update: false`, only the command downloads them.

## Features

- CSM reads the country and city from the City database. A Country database gives the country only.
- The ASN database gives ISP, organization and autonomous system number.
- With a paid account, `GeoIP2-Enterprise`, `GeoIP2-City` or `GeoIP2-Country` can replace the City database, and `GeoIP2-ISP` the ASN database. When several are configured, CSM reads the most detailed one.
- CSM does not read `GeoIP2-Domain`, `GeoIP2-Connection-Type` or `GeoIP2-Anonymous-IP`. A configuration that names them stays valid.
- CSM downloads the databases on first use.
- CSM updates them every 24 hours. The interval is configurable.
- An update checks the database records and lookup tree even when the download date is unchanged. CSM downloads a missing or damaged database again.
- Downloads are unpacked and checked in an unprivileged [worker](service-confinement.md#parse-worker-units), which needs root and systemd. When it cannot run, updates fail and the installed databases stay in use.
- For detailed ISP and organization information, CSM queries RDAP. It caches successful lookups for 24 hours and failures for 10 minutes.

## Where it's used

- The threat intel page uses it for top attackers and IP lookup.
- The firewall audit log shows country flags.
- Login alerts carry geographic context.
- Country-based login suppression (`trusted_countries`) uses the country.
- Mailbox checks use the network number to recognize satellite and in-flight gateways. See [A login or send from a new country](detection-realtime.md#a-login-or-send-from-a-new-country).
- Country blocking (`firewall.country_block`) uses address lists made from the databases. See [Country blocking](firewall.md#country-blocking).

## CLI

```bash
csm update-geoip                    # Manual database update
csm firewall update-geoip           # Update the databases and the country block lists
csm firewall lookup <ip>            # GeoIP + block status lookup
```

An address lookup reports country, city, ASN, organization and network when the local databases supply them. It leaves out fields that are missing.

When an address matches country blocks, the lookup keeps every matching country. A country-block match does not prevent ASN or city enrichment.

## API

```
GET  /api/v1/geoip              IP geolocation (?ip=&detail=1)
POST /api/v1/geoip/batch        Batch lookup (array of IPs)
```
