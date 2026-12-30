# CSM central protocol, format 2

## Purpose and audience

This document specifies how a CSM node works with the central abuse
database at rep.pidginhost.net: the signed files a node pulls, the keys that
sign them, and the signed requests a node sends. It is written for people
who implement a node, review one, or audit the service.

The test vectors published with this document (see Test vectors) cover the
main reader rules. Passing them is necessary, not enough: a reader must still
follow every MUST below.

The key words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119. A
reader is the part of a node that reads the files described here. Format 1,
the protocol that came before this one, is not described here.

## Roles

The central service runs at rep.pidginhost.net. It collects reports from
nodes, scores addresses and publishes a signed list. These keys take part
in the protocol:

| Key | Role |
|---|---|
| Root A, the primary root | The online root. It certifies signing keys and signs the discovery document. Its private key stays in a signing service that never exports it. |
| Root B, the recovery root | The offline root. Its private key never touches a networked machine. It is used only in an emergency: to revoke root A, and to sign certificates and discovery documents in its place. |
| Signing key | An online key that signs the lists. Root A certifies it for 60 days. |
| Node key | Each node's own key, registered when it joins. It signs the node's requests. |

A renewal job runs every week. When the current signing certificate has
30 days or less left, it generates a new signing key and has root A
certify it. On every run it has root A sign a fresh discovery document.
Before publication, the job verifies the certificate as embedded in the
document. It refuses configurations with multiple primary root revocations.

A node is a CSM install. It holds the public keys of both roots, built in and
replaceable in its configuration. It fetches the discovery document, pulls
the list, sends reports, and decides what to do with what it pulls. The
service never tells a node to block an address: it ships scores and classes,
and the node decides.

## JSON

Every JSON text in this protocol (files, payloads, headers, report bodies)
is I-JSON (RFC 7493): UTF-8 without a byte order mark, no duplicate member
names, no unpaired surrogates, numbers a reader can hold exactly. Member
names are case-sensitive: `Key_ID` is not `key_id` but an unknown member.
Producers never nest deeper than 32 levels and never repeat a member, so a
payload that repeats a member is outside this spec.

Readers MUST ignore unknown members, at every level of every object this
document describes. Readers MAY refuse nesting deeper than 32 levels,
unpaired surrogates in places the section Signed objects does not list, and
numbers outside the IEEE 754 double range in unknown members. No vector
contains these cases.

Integers in a payload are plain JSON integers, with no fraction and no
exponent (`80.0` and `8e1` are refused), from 0 to 2^53-1
(9007199254740991), so every JSON reader holds them exactly. Some fields
have narrower ranges, given where they are defined. A value outside its
range refuses the file.

Times are strings of the form `YYYY-MM-DDTHH:MM:SSZ`: RFC 3339, UTC, whole
seconds. Readers MUST accept this form after decoding JSON string escapes.
Other RFC 3339 forms are outside this spec.

## Signed objects

Every signed file is a JWS (RFC 7515) in the General JSON Serialization,
signed with EdDSA over Ed25519 (RFC 8037). The compact and flattened
serializations are refused.

```
{"payload":"<base64url>","signatures":[{"protected":"<base64url>","header":{...},"signature":"<base64url>"}]}
```

Base64url is RFC 4648 section 5 without padding. Readers MUST refuse
padding, line breaks, any other character outside the alphabet, and
non-zero trailing bits, so each byte string has exactly one encoding.

The file object:

| Member | Type | Rule |
|---|---|---|
| `payload` | string | Required. Base64url of the payload, a JSON object. |
| `signatures` | array | Required. 1 to 4 signature objects. |

A signature object:

| Member | Type | Rule |
|---|---|---|
| `protected` | string | Base64url of the protected header, a JSON object. Without it the signature is unusable. |
| `header` | object | Optional. The unprotected header. |
| `signature` | string | Required. Base64url of the signature bytes. |

The signature covers the RFC 7515 signing input: the `protected` string, a
period, and the `payload` string, as ASCII bytes. An Ed25519 signature is 64
bytes. A signature that is not 64 bytes does not verify; it does not refuse
the file or make the signature unusable. Producers require a full Ed25519
signature and apply the reader's size limits to the headers they emit.

The protected header is read for these members only:

| Member | Rule |
|---|---|
| `alg` | MUST be the string `EdDSA`. Any other value makes the signature unusable. |
| `kid` | The key id of the key that signed (see Key ids). |
| `typ` | The type of the file, from the table below. |
| `crit` | MUST be absent. A signature with `crit` is unusable. |

The unprotected header is read for `csm_cert` only: on a list signature it
carries the signing certificate, itself a JWS object. A `csm_cert` of JSON
null is the same as no `csm_cert`. Every other member is ignored, `jwk`,
`jku`, `x5u` and `x5c` included: keys come only from the key chain.

| `typ` | File | Signed by |
|---|---|---|
| `csm-list-snapshot` | A whole list | A signing key |
| `csm-list-diff` | A change from one list version to the next | A signing key |
| `csm-discovery` | The discovery document | A root |
| `csm-signing-cert` | A signing certificate | A root |
| `csm-revocation` | A root revocation | Root B |

### Refused files

Readers MUST refuse the whole file as malformed when:

- the file is not valid UTF-8, or not one JSON object;
- `payload` is missing or not a string;
- `signatures` is missing, not an array, empty, or longer than 4 (a reader
  stops at the fifth element without reading it);
- a signature element is not an object, or its `signature` is missing or not
  a string;
- `protected` is present but not a string, longer than 4096 characters, or
  does not decode to one JSON object in valid UTF-8;
- `header` is present but not an object (null included), or its raw JSON is
  longer than 16384 bytes;
- a base64url value breaks the rules above;
- a member name appears twice in the file object, in a signature object, in
  a protected header or in an unprotected header;
- an escaped unpaired surrogate, such as `\ud800` without a low half,
  appears in a member name at one of those four levels, or in any string of
  a protected header;
- the decoded payload is not valid UTF-8.

### Unusable signatures

A problem inside one signature makes only that signature unusable. It never
refuses the file:

- `protected` is absent;
- `alg` is absent, null, not a string, or not exactly `EdDSA`;
- `crit` is present, with any value, null and an empty array included;
- `kid` or `typ` is present and neither a string nor null. A null or absent
  `kid` or `typ` reads as the empty string.

An unusable signature never blocks a file and never helps one.

### Accepted files

A reader opens a file as one expected type. A list response can have either
of two types, so the reader checks the signatures for both. It selects a
type only through a usable signature that verifies under the key the section
Key chain gives for that type, so a failing diff signature cannot hide a
valid snapshot signature, in either order. If both types verify, the reader
uses the diff. It then reads the payload as the selected type. If neither
verifies, the reader returns `wrong_type` only if there is at least one
usable signature and none declares either list type. It returns
`untrusted` if there are no usable signatures or if a usable list signature
exists but fails verification.

A reader MUST NOT use the payload of a file it has not accepted, with one
exception: the root revocations in a discovery document (see Discovery). A
refused file changes nothing the reader holds, except through those root
revocations.

A refused file falls in one of these categories, which the vectors name:

| Category | Meaning |
|---|---|
| `malformed` | The file breaks a rule of this section, or its payload breaks the rules for its type. |
| `wrong_type` | The file has usable signatures, but none has the expected `typ`. |
| `untrusted` | The file has no usable signature at all, or none of the expected `typ` verifies. |
| `version_gap` | A diff does not start at the version of the list it is applied to. |

The type check comes before the payload is read: a reader refuses a file of
another type without reading its payload. For lists, certificates and
revocations the signature is checked before the payload, so a file whose
signature does not verify is `untrusted` whatever its payload holds. For a
discovery document the payload is read before the signature is checked; the
section Discovery gives the order.

## Key chain

### Key ids

A key id is `ed25519-` followed by the lowercase hex of the first 8 bytes of
the SHA-256 of the 32-byte public key. Readers compute ids from the keys they
hold and never trust an id a file claims. For example, the test key root-a
has the public key `2WJo4v_jWsepOeWpdKT6SqFIDIm1LMz9RGlw2QOuE3M` (base64url)
and the id `ed25519-b695a9348735850d`.

### Roots

A reader trusts exactly two root public keys: the primary, root A, and the
recovery root, root B. A signature by a root carries the root's key id as
`kid`. A reader verifies a root signature under root A when its `kid` is
root A's id, and under root B when its `kid` is root B's id, but never when
that id is revoked (see Root revocation). A root signature with any other
`kid` does not verify.

### Signing certificates

A signing certificate is a `csm-signing-cert` file signed by a trusted root.
Its payload:

| Member | Type | Rule |
|---|---|---|
| `key_id` | string | MUST be the key id of `public_key`. |
| `public_key` | string | Base64url of the 32-byte Ed25519 public key. |
| `not_before` | time | First second of validity. |
| `not_after` | time | Last second of validity. |

All four are required: missing, null or of the wrong JSON type is
malformed. The service certifies each key for 60 days, with `not_before`
five minutes before the time of issue, so a node with a slow clock still
accepts a fresh certificate.

A reader accepts a certificate at time now when it opens through a trusted
root, its payload follows the rules above, and `not_before <= now <=
not_after`: both ends are included. A certificate outside its validity is
`untrusted`. Producers refuse to sign a certificate whose validity ends
before it begins.

A list signature is trusted when all of these hold:

- its unprotected header carries a certificate the reader accepts at now;
- the certificate's `key_id` equals the signature's `kid`;
- that key id is not in the `revoked_keys` of the reader's discovery
  document;
- the signature verifies under the certificate's `public_key`.

A broken or untrusted certificate makes its signature fail to verify. It
does not make the list malformed. A list signed by a root directly carries
no certificate and is `untrusted`.

### Root revocation

A root revocation is a `csm-revocation` file. Its payload:

| Member | Type | Rule |
|---|---|---|
| `root_id` | string | The key id of the revoked root. |
| `issued_at` | time | When it was signed. |

Both are required. A revocation is valid only when it opens as a
`csm-revocation` file through a signature whose `kid` is root B's id and
that verifies under root B, root B's id has no stored revocation, and its
`root_id` is root A's id. Readers MUST ignore every other revocation,
without error: one that names root B, one signed by root A, one that does
not verify or one whose payload is broken.
Revocation is one-way: root B can revoke root A, and root A can never revoke
root B.

A node stores a valid revocation of root A permanently: it keeps the
revocation file, or the key id of the root it revoked, and applies it again
at every start. For the configured root pair it now trusts root B alone.
A certificate or discovery document signed by both roots still opens
through a valid root B signature. Revocations travel in the
`root_revocations` of a discovery document.

A key id with a stored revocation is untrusted for good, as the primary and
as the recovery root. On a root change, the node MUST check the key ids of
both new roots against its stored revocations, so an old root A that a later
release ships as root B stays untrusted. CSM refuses to use central data at
all when its configured root B is revoked.

Applying a revocation also changes what a node holds. The node verifies its
held discovery document again under the new trust and drops it if it no
longer verifies (see Discovery). It checks its held list again the same way
(see Held lists).

### Compromise procedures

A stolen signing key. Root A signs a discovery document that lists the key's
id in `revoked_keys`, and the renewal job certifies a new signing key at
once. As soon as a node accepts the new document, it ignores list signatures
by the stolen key. It drops its held list and pulls a full snapshot if it
accepted any file in that list through the stolen key (see Held lists).

A stolen root A. On an offline machine, root B signs a revocation of root A,
a certificate for a new signing key and a discovery document that carries
both. The service publishes all three together so nodes can revoke root A
and accept lists through root B in the same pull. The emergency certificate
and discovery document last about 60 days. The service renews them by hand
before they expire until a CSM release ships new roots. Nodes
recover without a CSM release. A thief could use root A to sign a discovery
document dated far in the future. That does not block recovery: when a node
applies root B's revocation, the document root A signed no longer verifies,
so the node drops it and accepts root B's document whatever its
`issued_at`. Nodes drop held lists that relied on root A at once.

A stolen root B. Whoever holds root B can revoke root A and sign
certificates and discovery documents that every node accepts, until a CSM
release ships new roots. Nothing in the protocol limits this. Root B is kept
offline, encrypted, in more than one place, for that reason.

## Discovery

The discovery document tells a node where the lists are, which signing keys
are revoked and how often to pull. It is a `csm-discovery` file signed by a
trusted root, served at:

```
https://rep.pidginhost.net/.well-known/csm-discovery
```

This URL is fixed for good once a CSM release ships it.

The payload:

| Member | Type | Rule |
|---|---|---|
| `issued_at` | time | When it was signed. |
| `expires_at` | time | 14 days after `issued_at`, longer in an emergency (see Compromise procedures). |
| `min_reader` | integer, at least 1 | The lowest reader level that may act on central data. |
| `pull_interval` | integer, at least 1 | Suggested seconds between pulls. |
| `formats` | array of objects | The formats the service offers, below. |
| `signing_certs` | array of objects | The current signing certificates, each a `csm-signing-cert` file. |
| `revoked_keys` | array of strings | Revoked signing key ids, each a non-empty string. |
| `root_revocations` | array of objects | At most 4 items, each a `csm-revocation` file. |

Each item of `formats`:

| Member | Type | Rule |
|---|---|---|
| `format` | integer | The format number: 2 for this document. |
| `status` | string | `current` or `previous`. |
| `list_url` | string | URL of the list endpoint. |
| `report_url` | string | URL of the report endpoint. |
| `end_of_support` | time | Optional: when the format's endpoints close. Null is the same as absent; any value other than null or a time is malformed. |

Every member but `end_of_support` is required: missing, null or of the wrong
JSON type refuses the document as malformed. So do an `end_of_support` that
is neither null nor a time, and an item of `signing_certs` or
`root_revocations` that is not a JSON object. Readers MUST NOT refuse a
document for a `status` they do not know or a format number they do not
implement.

A reader reads a discovery document in this order:

1. It reads at most 1 MiB and one byte of the response body, and refuses a
   larger document as malformed before parsing it.
2. It parses the file and checks that it has a usable `csm-discovery`
   signature, refusing it (`wrong_type` or `untrusted`) before reading the
   payload if it has none.
3. It reads the payload under the rules above, so a broken payload is
   malformed before any signature is checked. More than 4 root revocations
   refuses the document before any of them is checked. A conforming
   document carries at most one.
4. It checks each root revocation on its own, as in Root revocation. A valid
   one takes effect at once and stays in effect, even if the document then
   fails to verify: each revocation authenticates itself.
5. It verifies the document under the remaining trusted roots. A document
   whose only valid signature came from the root it revoked is refused.

Opening a document does not check its expiry. A document is unexpired while
now is before its `expires_at`. An `issued_at` after `expires_at` is not
checked; such a document is simply expired. The service signs a new document
every week, so a failed renewal run leaves a week to fix it.

A node fetches the document at start and on every pull cycle, and keeps the
last one it accepted. It replaces it only with an accepted document whose
`issued_at` is later, and never goes back to an older one. The
`revoked_keys` of the document it holds are the signing keys it refuses.

When a root revocation takes effect (step 4 above), the node first verifies
its held document again under the new trust. If that no longer verifies, the
node drops it, and accepts the next valid document whatever its
`issued_at`: the rollback rule starts again from that document. So a
document dated far in the future and signed by a stolen root A cannot block
root B's emergency document.

Whenever a node accepts a new document or applies a root revocation, it also
checks its held list again (see Held lists).

A node uses the highest format it implements that `formats` lists. If it
implements none of them, it stops acting on central data and tells its
admin to upgrade CSM. If `min_reader` is above its reader level, it does the
same. It clamps `pull_interval` to its own minimum and maximum.

A node does not need `signing_certs` to verify a list: each list carries its
own certificate.

## Format 2 lists

### Reader levels

A reader level is a whole number this spec defines, not a CSM version. A
level 1 reader knows:

- format 2;
- the classes `bruteforce`, `php_relay`, `credential_stuffing`,
  `bad_asn_egress`, `spam` and `web_attack`;
- no `requires` features.

A later revision of this spec defines each higher level.

### Snapshots and diffs

A snapshot is a `csm-list-snapshot` file. Its payload:

| Member | Type | Rule |
|---|---|---|
| `format` | integer | MUST be 2. |
| `min_reader` | integer, at least 1 | The lowest reader level that may act on the list. |
| `version` | integer | The list version. |
| `issued_at` | time | When the list was published. |
| `expires_at` | time | `issued_at` plus 48 hours. |
| `entries` | array of objects | The entries, below. |

A diff is a `csm-list-diff` file. Applied to the list at `from_version`, it
gives the list at `to_version`. Its payload:

| Member | Type | Rule |
|---|---|---|
| `format` | integer | MUST be 2. |
| `min_reader` | integer, at least 1 | As in a snapshot. |
| `from_version` | integer | The version it applies to. |
| `to_version` | integer | The version it gives. MUST be above `from_version`. |
| `issued_at` | time | As in a snapshot. |
| `expires_at` | time | As in a snapshot. |
| `added` | array of objects | New entries. |
| `changed` | array of objects | Entries that replace held ones with the same key. |
| `removed` | array of strings | Keys of held entries to drop, each a non-empty string. |

Every member in both tables is required: missing, null or of the wrong JSON
type is malformed, and the arrays are always present, possibly empty. The
name `tier` is reserved for a later format; producers do not emit it.

An entry:

| Member | Type | Rule |
|---|---|---|
| `key` | string | The address, as canonical IP text. |
| `score` | integer, 0 to 100 | How strongly the service rates the address. |
| `classes` | array of strings | Optional: the kinds of abuse seen. Missing or null is the same as empty: the entry is kept and not acted on. |
| `last_seen` | time | When the abuse was last seen. |
| `requires` | array of strings | Optional: features a reader needs to act on the entry. |

Producers sort entries and removed keys by key, never repeat a key, sort
classes with no repeats, and omit `requires` when it is empty. Readers do
not depend on that order.

Canonical IP text is what the Go call `net.ParseIP(key).String()` returns
for the key. An IPv4 address is dotted decimal without leading zeros. An
IPv6 address is in the RFC 5952 section 4 form (lowercase hex, no leading
zeros in a group, the longest run of two or more zero groups shortened to
`::`, the first on a tie) with no dotted IPv4 part. An IPv4-mapped IPv6
address is written as the plain IPv4 address. So `203.0.113.5` and
`2001:db8::1` are canonical, while `203.0.113.005`, `::ffff:203.0.113.5`,
`2001:DB8::1` and `2001:db8::192.0.2.1` are not.

### Reading entries

A reader reads each entry of a snapshot, and of `added` and `changed` in a
diff, this way:

1. The entry MUST be an object whose `key` is a non-empty string. Its
   `requires`, when present, MUST be an array of strings. A null value is
   malformed.
2. If `requires` names a feature the reader lacks, the entry is opaque. The
   reader keeps it by its key and reads nothing else in it, so a later format
   may give its other members any form. It does not act on it.
3. Otherwise the entry MUST be fully valid: `key` is canonical IP text,
   `score` an integer from 0 to 100, `last_seen` a time, and `classes`, when
   present and not null, an array of strings.
4. The reader drops the classes it does not know and keeps the rest in the
   order they come. An entry left with no known class is kept and not acted
   on. So is an entry whose `classes` is missing, null or empty.

Any entry that breaks rules 1 or 3 refuses the whole file as malformed. So
does a key that appears twice in a snapshot, or more than once across
`added`, `changed` and `removed` of one diff, opaque keys included.

A list whose `min_reader` is above the reader's level is still read under the
reader's own rules: an entry the reader cannot read still refuses the file.
A producer that adds a new entry shape therefore wraps it in `requires`, and
raises the `min_reader` of the discovery document together with that of the
list.

### Applying diffs

A reader applies a diff to the list it holds:

- `from_version` MUST equal the version it holds. Otherwise the diff is
  refused as `version_gap`.
- Every key in `removed` and `changed` MUST be in the held list, and no key
  in `added` may be. Otherwise the diff is refused as malformed.
- The result has the diff's `to_version`, `min_reader`, `issued_at` and
  `expires_at`, and the held entries with the diff's changes made by key.

After either refusal the node keeps its list and pulls again with `since=0`,
which always gets a snapshot (see Held lists). So a node that missed a
version, or whose list no longer matches the service's, recovers whatever
the service answers for `since=N`.

Opaque entries take part like any other, so a later diff can remove an entry
the reader never acted on. Each file is checked on its own: during a key
rotation a diff signed by the new signing key applies to a snapshot signed
by the old one.

### Held lists

For each file in the list it holds, the snapshot and every diff applied
since, a node keeps the signing key id of the signature it accepted the file
through, and the key id of the root that signed that key's certificate.

Whenever the node accepts a new discovery document or applies a root
revocation, it checks that every such root is still trusted and that no
such signing key id is in the `revoked_keys` it now holds. Certificate
validity periods are not checked again: each file was inside them when it
was accepted. If any check fails, the node stops acting on the list, drops
it, and pulls with `since=0`. Published versions start at 1, so `since=0`
always gets a snapshot.

A node keeps the list with the highest version it has accepted. While that
list is unexpired it does not replace it with a snapshot of a lower version.
Once it has expired, or the node has dropped it, any valid snapshot may
replace it. The same rule applies to the snapshot a node pulls after a
refused diff (see Applying diffs).

These are rules of the node: a single file cannot show them, and no vector
tests them.

### Acting

A reader acts on central data only while all of these hold:

- it holds an accepted discovery document, now is before that document's
  `expires_at`, and the document's `min_reader` is at most its level;
- it holds an accepted list, now is before the list's `expires_at`, and the
  list's `min_reader` is at most its level.

The reader keeps the entries it does not act on, so later diffs still apply.
When any condition fails, the node stops acting on central data and warns its
admin. Stopping lifts only what the node did because of central data; its
own detections and blocks are untouched. It keeps pulling and acts again once
all conditions hold.

### Transport

The list endpoint answers with `Content-Encoding: gzip` and `Vary:
Accept-Encoding` when the request carries `Accept-Encoding: gzip`, and with
the plain file otherwise. Readers MUST stop reading a list body past 64 MiB
after decompression. Publishers apply the same limit to the complete
signed file.

## Requests

### Envelope v2

Every request except the one for the discovery document carries an Ed25519
signature by the node's key over these canonical bytes:

```
LP("csm-envelope-v2") LP(host) LP(node_id) LP(key_id) LP(method) LP(path) LP(body_hash) LP(nonce) TS
```

`LP(x)` is the length of x as 4 bytes big-endian, then the bytes of x. `TS`
is the timestamp as 8 bytes big-endian, Unix seconds. Each field is at most
65536 bytes, and `host` is not empty.

| Field | Value |
|---|---|
| `host` | The host name of the endpoint URL, lowercase, without port. An IPv6 literal goes without brackets. For `https://rep.pidginhost.net/v2/list` it is `rep.pidginhost.net`. |
| `node_id` | The node id given when the node joined, `n_` and 24 lowercase hex digits. In a request to join it is `new`. |
| `key_id` | The id of the node key given when the node joined or changed its key, `k_` and 24 lowercase hex digits. It is not a key id of the form in Key ids. In a request to join it is `new`. |
| `method` | The HTTP method: `GET` or `POST`. |
| `path` | The request path without the query string, such as `/v2/list`. The `since` parameter is not signed. |
| `body_hash` | The 32 bytes of the SHA-256 of the request body. A GET has an empty body. |
| `nonce` | A nonempty UTF-8 header value the node never uses again. For example, encode 16 random bytes as 32 lowercase hex digits. |
| `TS` | The time of the request. |

The request carries the envelope in five headers, each exactly once and not
empty:

| Header | Value |
|---|---|
| `X-CSM-Node` | `node_id` |
| `X-CSM-Key` | `key_id` |
| `X-CSM-Timestamp` | `TS` in decimal |
| `X-CSM-Nonce` | `nonce` |
| `X-CSM-Signature` | `ed25519=` and the 64-byte Ed25519 signature as 128 hex digits |

The service checks `host` against its own configured public host names,
never against the request's Host header, so a request signed for one server
is refused by another. The `/v2/` endpoints accept only envelope v2, and the
format 1 endpoints only envelope v1, so a signature made for one never
verifies on the other.

The service refuses a timestamp more than 5 minutes behind its clock or more
than 30 seconds ahead of it. It checks for repeated nonces across all keys
and formats of the node. Requests to join use a separate nonce history per
public key. Only successful joins enter that history. PostgreSQL keeps each
nonce until 6 minutes after the signed time, including a minute for clock
differences. Sign retries with a fresh timestamp and nonce.

A missing, repeated or malformed envelope header, an invalid signature, an
unknown, pending or revoked node, a retired key, a bad timestamp or a replay
gives 401.
The service does not say which check failed. A limit can give 429 before
these checks finish. A failed store check gives 503.

### Endpoints and status codes

The gateway answers 403 on every endpoint if the client's address is outside
its node allowlist. With format 2 disabled, the service answers 404 on all
the endpoints below.

`GET /.well-known/csm-discovery` carries no envelope. HEAD returns the same
headers without the body.

| Status | When |
|---|---|
| 200 | The body is the discovery file. |
| 403 | From the gateway, as above. |
| 405 | The method is not GET or HEAD. |

`GET /v2/list?since=N`, where N is the version the node holds. A node that
holds no list leaves out `since` or sends `since=0`.

| Status | When |
|---|---|
| 200 | The body is a diff from N to the current version when the service has one, otherwise the current snapshot. The reader picks the type from a verified signature (see Accepted files). |
| 304 | N is the current version. There is no body. |
| 400 | The query is malformed, `since` is repeated or cannot be parsed as an unsigned 64-bit decimal integer, or the request declares a body or transfer encoding. |
| 401 | The envelope is refused. |
| 403 | From the gateway, as above. |
| 405 | The method is not GET. |
| 429 | The node pulls too often, or too many requests from its address failed authentication. `Retry-After` gives the seconds to wait. |
| 503 | The replica has no signed format 2 list, N is above its current version, or a store the check needs is down. Retry later. |

`POST /v2/report` with the report body below.

| Status | When |
|---|---|
| 202 | The report is recorded. There is no body. |
| 400 | The body cannot be read, is not valid JSON, is not an object (an array, for example), has data after the object, or has a member that does not decode: the wrong JSON type, a time that does not parse, or a count with a fraction or out of range. |
| 401 | The envelope is refused, or the node is revoked. |
| 403 | From the gateway, as above. |
| 405 | The method is not POST. |
| 413 | The body is over 64 KiB. |
| 422 | The report decodes but is invalid: `ip` is missing, not an address or not a public one; `class` is missing or unknown; `count` is missing or below 1; `first_seen` or `last_seen` is missing; or `first_seen` is after `last_seen`. A member of JSON null counts as missing, and a body of JSON null as an object with every member missing. |
| 429 | The node sends too fast, it has reached its daily cap of new addresses, or too many requests from its address failed authentication. `Retry-After` gives the seconds to wait: until the next UTC midnight for the cap. Only the cap also sends `X-CSM-Retry-Scope: address`: reports of addresses the node already reported are still accepted. |
| 503 | A store is down. Retry later. |

## Joining, changing the key and leaving

Registration starts closed. These four endpoints require format 2 and
PostgreSQL. Without either, the service answers 404. They accept only POST
and return 405 for any other method. The gateway's 403 applies here too.
An operator's node cannot change its key or leave through these endpoints.

A server that joins can pull the list and report at once. Its reports do
not count towards the list until an operator raises its trust. It may send
one report a second per replica, with bursts of 30, and add 500 new
addresses per UTC day across all replicas. The service removes it after
90 days without contact. A successful join or renewal counts. So does
any signed request that passes authentication and the replay check, even
if the service later refuses the body.

The service checks the envelope headers before reading the body. It answers
413 for a body over 4 KiB, even on a route that expects no body. A read
failure gives 400. Join and key change each take one UTF-8 JSON object.
Member names are case-sensitive. Repeated top-level names and wrong types
give 400. Unknown members are ignored. A null value counts as missing.
Write the 32-byte Ed25519 public key and 64-byte proof as canonical
unpadded base64url.

### Join

`POST /v2/register`. The server generates its key pair first and signs the
envelope with it, with `node_id` and `key_id` set to `new`.

| Member | Type | Rule |
|---|---|---|
| `public_key` | string | The key that signed this request. |
| `terms_version` | integer | The version of the contributor terms that the server's admin accepted. It must be the version in force. |
| `location_confirmed` | boolean | `true`: the admin confirmed the section of the terms on where a server may be. |

A client MUST NOT send `terms_version` or `location_confirmed` unless an admin
agreed to them.

The answer is a JSON object with `node_id` and `key_id`, which the node uses
from then on. Retry a lost answer with the same key and a new nonce to get
the same ids. Use the same procedure to accept new terms. A retry or renewal
with an active key works even when registration is closed or full.

Each replica allows 20 attempts per source, then one per hour. IPv6
addresses count together by /64. This limit applies before the envelope
headers are read. Both ids must be `new`. The service reads the key from
the body, verifies the envelope, then checks the terms and confirmation.

| Status | When |
|---|---|
| 200 | The server takes part. The body holds its ids. |
| 400 | The body is malformed, or `public_key` is missing or not a key. |
| 401 | Either id differs from `new`, or the envelope is refused. |
| 409 | The key belongs to an operator's node, was retired, or belongs to a server that left or was removed. Use a new key. |
| 413 | The body is over 4 KiB. |
| 422 | `terms_version` is missing or differs from the version in force, or `location_confirmed` is missing or false. |
| 429 | The source has tried too often or the daily limit on new servers is full. `Retry-After` gives the seconds to wait, until UTC midnight for the daily limit. |
| 503 | Registration is closed to new servers (`Retry-After: 86400`), this replica is busy with joins (`Retry-After: 1`), or a store failed. |

### Change the key

1. `POST /v2/key`, signed with the current key:

   | Member | Type | Rule |
   |---|---|---|
   | `public_key` | string | The new key. |
   | `signature` | string | The new key's signature over the ASCII text `csm-new-key-v1`, one space and the node id. |

   The answer is a JSON object with `key_id`, the id of the new key. Both keys
   work now. Repeating the request with a fresh envelope gives the same id
   until confirmation. Starting over with the current key and another new
   key retires the unconfirmed key. Only the signing key and the proposed
   key stay active.
2. The node stores the new key and its id.
3. `POST /v2/key/confirm`, signed with the new key and without a body. Every
   other key of the node stops working. The answer is 204.

Only the proposed key can confirm a pending change. It cannot start another
change before confirmation. If it is already the only active key, repeating
the confirmation succeeds. A replaced key can never be used again.

### Leave

`POST /v2/leave`, signed with the node's key and without a body. The service
deletes the node's reports and refuses its keys from then on. The answer is
204. If the answer is lost, retry with a fresh envelope. A completed departure
causes the retry to get 401. Other authentication failures also give 401, so
that status alone does not confirm deletion. To take part again, the server
joins with a new key.

The contributor terms say what the server then does with its copy of the list.

### Status codes

For `/v2/key`, `/v2/key/confirm` and `/v2/leave`, the service verifies the
envelope before interpreting the body. These routes share one limit per
node per replica. They allow 10 attempts, then one per hour. A signed
attempt spends an allowance even if the body is refused.

| Status | When |
|---|---|
| 200 | `/v2/key` returns the new key id. |
| 204 | Confirmation or departure succeeded. There is no body. |
| 400 | The body is malformed, `public_key` is missing or not a key, or a request without a body has one. |
| 401 | The envelope is refused, or the node or key is revoked. |
| 409 | An operator added the node, the proposed key was already used, or the signer cannot start or confirm this change. |
| 413 | The body is over 4 KiB. |
| 422 | On `/v2/key`, `signature` is missing, is not canonical base64url or does not prove the new key. |
| 429 | The node sends too many of these requests, or too many requests from its address failed authentication. `Retry-After` gives the seconds to wait. |
| 503 | A store operation failed. Retry with a fresh envelope, including when the service could not delete the reports. |

## Report body

A report is one JSON object:

| Member | Type | Rule |
|---|---|---|
| `ip` | string | The address that showed the abuse, IPv4 or IPv6. |
| `class` | string | One of the level 1 classes. |
| `count` | integer, at least 1 | How often it was seen. The service counts at most 10000 per report. |
| `first_seen` | time | When it was first seen. |
| `last_seen` | time | When it was last seen, not before `first_seen`. |

A report holds nothing else: no host names, accounts, mailboxes, file paths
or message content. The service attributes a report to the node that signed
it, never to anything in the body. It ignores unknown members, and refuses an
unknown class with 422: the service is always the newest party, so a class
it does not know is an error. A `last_seen` ahead of the service's clock is
set to the service's time, and so is a `first_seen` ahead of it.

## Format lifecycle

- Format 1 came before this document. It is served only while existing
  nodes move to format 2, then removed. New nodes use format 2, and outside
  registration requires it.
- From format 3 on, the previous format stays served for 12 months after the
  new one ships. During that time the discovery document lists it with status
  `previous` and an `end_of_support` date. Then its endpoints close and the
  discovery document stops listing it.
- Raising `min_reader` retires older readers: they stop acting on central
  data and tell their admin to upgrade. The service raises it in the
  discovery document and in the lists together.

## Test vectors

The vectors are JSON files, one per vector, published with this document in
the directory `protocol/vectors` next to it. A file's name is its `name`
member. There are 38: 34 reader vectors and four envelope vectors. Every
error category has at least one.

### Test keys

Every key in the vectors is derived from a label: the Ed25519 seed is the
SHA-256 of the ASCII text `csm-vector ` followed by the label. These keys are
public test material. Never trust or enroll them anywhere.

| Label | Role in the vectors | Key id |
|---|---|---|
| root-a | Root A, the primary | `ed25519-b695a9348735850d` |
| root-b | Root B, the recovery root | `ed25519-4ea43ca510096b1e` |
| root-x | A root no reader trusts | `ed25519-67e9a46fb081ba63` |
| sig-1 | A signing key | `ed25519-eb0c22e1cb2683ad` |
| sig-2 | A second signing key | `ed25519-4d4aa76946692a1d` |
| node-1 | The node key of the envelope vectors | Not used: the envelope carries the id the service gave the key |
| node-2 | The new key in `envelope-v2-key` | Not used |

### Reader vectors

Every vector whose name does not start with `envelope-v2` is a reader vector:

| Member | Value |
|---|---|
| `name` | The vector's name. |
| `description` | What the vector checks, in plain words. |
| `reader_level` | The reader level to run with. All current vectors use 1. |
| `now` | The time to read at. |
| `roots` | `primary` and `recovery`: the base64url public keys of root A and root B. |
| `discovery` | A discovery file the reader holds before the input, or null. |
| `base` | For a diff input, the snapshot the reader holds before the input; null otherwise. |
| `input` | The file to read, embedded as a JSON value. |
| `input_type` | The type to open `input` as: `csm-list-snapshot`, `csm-list-diff` or `csm-discovery`. |
| `expect` | The outcome, below. |

`discovery`, `base` and `input` are files embedded as JSON values, not as
strings. A runner MUST pass the exact text of each value, as it appears in the
vector file, to the reader. It MUST NOT decode and encode it again: that could
drop a repeated member or change the sizes the reader checks.

To run a vector, a reader:

1. Trusts `roots.primary` as root A and `roots.recovery` as root B, and
   reads at level `reader_level`.
2. When `discovery` is not null, reads it as its discovery document at
   `now`, so its root revocations and revoked keys apply. It always opens.
3. When `input_type` is `csm-list-diff`, reads `base` as the list it holds.
   It always opens.
4. Reads `input` as `input_type` at `now`, and applies it to `base` when it is
   a diff.
5. Compares what it got with `expect`.

`expect` has these members:

| Member | Value |
|---|---|
| `result` | `accept` or `refuse`. |
| `error` | Null when accepted, otherwise the category: `malformed`, `wrong_type`, `untrusted` or `version_gap`. |
| `acting` | Whether the reader acts on central data at `now`, by the rule in Acting. |
| `entries` | Every entry the reader holds after the input, sorted by key in byte order. |

Each item of `entries` has `key`, `acted` and `classes`. `acted` is true when
the entry is not opaque and has at least one known class: it says the entry
is one the node would act on, while `acting` says whether the node acts on
central data at all. So `acted` can be true while `acting` is false.
`classes` holds the known classes the reader kept, empty when `acted` is
false. An entry with `acted` true also has `score` and `last_seen`. The
vectors only carry sorted classes with no repeats, so a reader that sorts
classes and one that keeps their order give the same result.

Some cases have fixed values. These are conventions of the vector format,
not node behaviour:

- A refused input has `acting` false and `entries` empty, whatever the reader
  held before it. The vector reports only what the input gave. A node that
  refuses a file keeps what it held (see Accepted files), so a node that
  refuses a diff still holds its list.
- When `discovery` is null, `acting` follows from the list alone: its
  `min_reader` and its expiry.
- When the input is a discovery document, `entries` is empty and `acting` is
  the discovery half of the rule: the document is unexpired at `now` and its
  `min_reader` is at most `reader_level`.

| Vector | Checks | Result |
|---|---|---|
| `snapshot-basic` | A snapshot through the whole chain, with a discovery document. | accept, acting |
| `snapshot-unknown-fields` | Unknown and case-variant members at every level. | accept, acting |
| `snapshot-null-requires` | An entry with a null feature list. | refuse, `malformed` |
| `snapshot-escaped-time` | An observation time with a JSON escape. | accept, acting |
| `discovery-restores-acting` | A new document supports the reader level again. | accept, acting |
| `snapshot-invalid-entry` | A correctly signed snapshot with an entry of score 101 and no `requires`. | refuse, `malformed` |
| `snapshot-unknown-class` | Unknown classes dropped; an entry with none left is kept, not acted on. | accept, acting |
| `snapshot-requires-unknown` | An entry that requires an unknown feature is kept, not acted on. | accept, acting |
| `diff-removes-opaque-entry` | A diff removes that entry. | accept, acting |
| `diff-version-gap` | A diff from version 8 on a list at version 7. | refuse, `version_gap` |
| `snapshot-min-reader-2` | A list above the reader's level. | accept, not acting |
| `discovery-min-reader-2` | A discovery document above the reader's level. | accept, not acting |
| `snapshot-expired` | Now is the list's `expires_at`. | accept, not acting |
| `discovery-expired` | Now is the discovery document's `expires_at`. | accept, not acting |
| `snapshot-as-diff` | A snapshot opened as a diff. | refuse, `wrong_type` |
| `snapshot-as-discovery` | A snapshot opened as a discovery document. | refuse, `wrong_type` |
| `cert-expired` | The certificate expired a second before now. | refuse, `untrusted` |
| `cert-unknown-root` | The certificate is signed by root-x. | refuse, `untrusted` |
| `cert-key-revoked` | The signing key is in `revoked_keys`. | refuse, `untrusted` |
| `cert-key-revoked-kid-mismatch` | A revoked key signs under another key's `kid`. | refuse, `untrusted` |
| `cert-valid-at-not-after` | Now is the certificate's `not_after`. | accept, acting |
| `snapshot-signed-by-root` | A list signed by root A, with no certificate. | refuse, `untrusted` |
| `file-duplicate-payload` | The file object repeats `payload`. | refuse, `malformed` |
| `root-a-revoked-a-cert-refused` | Root B revoked root A; a root A certificate. | refuse, `untrusted` |
| `root-a-revoked-b-cert-accepted` | Root B revoked root A; a root B certificate. | accept, acting |
| `revocation-of-b-ignored` | Root A's revocation of root B has no effect. | accept, acting |
| `self-revocation-ignored` | Root A's revocation of itself has no effect. | accept, acting |
| `revocation-forged-ignored` | A revocation with root B's `kid` that root-x signed has no effect. | accept, acting |
| `discovery-signed-by-revoked-root` | A document signed by root A carries root B's revocation of root A. | refuse, `untrusted` |
| `alg-none` | The only signature has `alg` none. | refuse, `untrusted` |
| `alg-hs256` | The only signature has `alg` HS256. | refuse, `untrusted` |
| `two-signatures-one-valid` | A bad first signature and a good second one. | accept, acting |
| `rotation-overlap-diff` | A diff by sig-2 on a snapshot by sig-1. | accept, acting |
| `discovery-basic` | A discovery document as input. | accept, acting |

### Envelope vectors

`envelope-v2` is a signed report request. `envelope-v2-list` is a signed
`GET /v2/list?since=7`: its `path` has no query and its body is empty, so
`body_hex` is empty and `body_hash` is the SHA-256 of no bytes.
`envelope-v2-register` is a request to join, and `envelope-v2-key` a request
to change the key to node-2, with node-2's signature in its body. All have
these members:

| Member | Value |
|---|---|
| `name`, `description` | As in a reader vector. |
| `host`, `node_id`, `key_id`, `method`, `path`, `nonce` | The envelope fields, as text. |
| `timestamp` | `TS`, Unix seconds. |
| `body_hex` | The request body, hex. |
| `private_seed_hex` | The 32-byte Ed25519 seed of node-1, hex. |
| `canonical_hex` | The canonical bytes, hex. |
| `signature_hex` | The Ed25519 signature over them, hex. It goes in `X-CSM-Signature` after `ed25519=`. |

A node MUST produce exactly `canonical_hex` from the fields and the body, and
exactly `signature_hex` from the seed. Ed25519 signatures are deterministic.
