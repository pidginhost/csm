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
- An update checks the database records and lookup tree even when the download date is unchanged. CSM downloads a missing or damaged database again. If the check cannot run, CSM keeps the installed database.
- Downloads and lookups run in unprivileged [workers](service-confinement.md#parse-worker-units), which need root and systemd. See [When lookups are not available](#when-lookups-are-not-available).
- For detailed ISP and organization information, CSM queries RDAP. It caches successful lookups for 24 hours and failures for 10 minutes.

## Where it's used

- The threat intel page uses it for top attackers and IP lookup.
- The firewall audit log shows country flags.
- Login alerts carry geographic context.
- Country-based login suppression (`trusted_countries`) uses the country.
- Mailbox checks use the network number to recognize satellite and in-flight gateways. See [A login or send from a new country](detection-realtime.md#a-login-or-send-from-a-new-country).
- Country blocking (`firewall.country_block`) uses address lists made from the databases. See [Country blocking](firewall.md#country-blocking).

## When lookups are not available

The workers cannot run without systemd or without root, or on RHEL 8 with SELinux enforcing. CSM then reports `email_av_isolation_unavailable` and works as if no database were installed:

- Addresses have no country, city or network name in the web interface, in alerts and in `csm firewall lookup`. Updates fail and the installed databases stay.
- `trusted_countries` matches nothing, so cPanel logins from these countries are reported.
- Mailbox checks for new countries and satellite networks, `bad_asn_outbound` and the crawl check by network do nothing.
- CSM recognizes a CDN edge only by the built-in address ranges, not by its network number.

Country blocking keeps its current address lists.

A lookup waits at most 2 seconds, including for a batch of addresses. If the worker stops partway through a batch, CSM keeps completed answers and reports the rest as unavailable. When a worker fails, or its slow answers add up to 4 seconds within 30 seconds, CSM answers new lookups with "unknown" for 30 seconds and then tries again. Cached answers stay in use for up to an hour or until a database reload.

For up to 10 minutes after the ASN lookup stops working, CSM withholds new automatic web blocks when it cannot rule out a configured CDN edge. This includes blocks of a range containing a possible edge. Blocks already queued are not affected. The log names up to 10 distinct addresses per scan. A host with only a City or Country database uses the built-in edge ranges as usual.

### Mailbox logins during an outage

A login that CSM cannot locate adds no country to the history until the lookup succeeds. A newer webmail login clears the previous origin immediately. A pending login can explain later sends from its country for 30 days, even during a long interruption.

CSM retries every minute and before checking a later login or authenticated send for the same mailbox. It checks logins in order using the times in the logs. A login already too old to act on when CSM read the backlog can still produce a notice. A login from before a mailbox release adds no new evidence, even if the webmail session sends mail after release.

CSM keeps up to 10,000 mailbox and address pairs in memory until restart. At most three logins per pair count toward the mailbox's history, including the first, the last and the latest webmail login.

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
