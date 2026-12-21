[← Wallet](../wallet.md)

# Wallet HTTP API

A running `wallet serve` instance exposes this API. [Remote CLI commands](#remote-control) use it too.

## Endpoints

> **No authentication.** Anyone who can reach the port can control the wallet and read its credentials. Use it for local development and isolated test networks with test data. Public deployments should use [`--demo`](../public-demo.md). It disables administrative operations, restricts outbound connections and resets state periodically. The remaining data and endpoints are public.

> **Path prefix.** If `--base-url` includes a path prefix, such as `https://example.com/some/context`, prepend it to every path on this page (`/some/context/api/credentials`). Links in responses, such as credential image URLs, already include it. See [reverse proxy setup](../reverse-proxy.md).

> **Browser origin checks.** Cross-origin API requests (by their `Origin` header) receive `403`. The Digital Credentials API endpoint is the exception because verifier pages call it from their own origins. CLI tools normally send no `Origin` header. The wallet accepts its own origin and the configured `--base-url`.

### Consent ownership

`GET /api/requests` and the event stream return the caller's own requests and unowned requests. This does not authenticate users.

A client that opens a wallet page supplies the same browser ID in the page's `owner` query parameter and the API's `X-Eudi-Owner` header. The CLI and remote URL handler do this automatically. Requests without a browser ID remain visible to all callers, including curl, CI jobs and commands using `--no-open`.

The `mine` field of a request document shows ownership. Bundled clients also send `X-Eudi-Client: <name>/<release>`. The server logs an upgrade notice once for interactive submissions that omit it.

`GET /api/error` and `DELETE /api/error` follow the same ownership rules. A caller can read and clear its own errors and unowned errors.

To approve or deny a request through `POST /api/requests/{id}/approve` or `/deny`, the caller must own it or pass `?request=<id>`. The wallet includes that ID in the browser redirect URL. Other callers receive `404`.

`GET /api/credentials` accepts optional `limit` and `offset` query parameters and reports the total number of stored credentials in the `X-Total-Count` response header. Without parameters it returns every credential. An offset past the end returns an empty array.

A credential has `issuer_name` when the issuer metadata names the issuer (OID4VCI 1.0 §12.2.4). The wallet saves the name at issuance and updates it at renewal. Credentials the wallet generates have the name of its own issuer. Anyone can choose this name, so `issuer` stays the identity of the issuer. Pending [deferred credentials](#deferred-issuance) report it too.

Protected baseline credentials cannot be deleted or revoked through the API. Individual operations return `403`. Deleting all credentials preserves protected entries and reports `kept_protected`. The public demo marks its generated PIDs as protected. Changing the flag requires direct access to stored state, such as editing `wallet.json` on the file backend.

### Languages

Issuers, verifiers and Type Metadata give texts in several languages. The credentials, the consent requests and their event stream show each text in the language of the request's `Accept-Language` header. Without a match, or without the header, they show English, else the first language. These answers send `Vary: Accept-Language` ([ADR-0035](../adr/0035-the-wallet-picks-translations-per-request.md)).

```bash
curl -H 'Accept-Language: de' http://localhost:8085/api/credentials
```

### Errors

Every endpoint under `/api` answers errors with the same JSON object. So do the registrar and the decoder. It has the shape of an OAuth 2.0 error response (RFC 6749 §5.2). `error` is a code for programs. `error_description` says what went wrong.

```json
{"error": "invalid_request", "error_description": "invalid JSON body: invalid character 'n' looking for beginning of value"}
```

| Status | `error` | Cause |
|--------|---------|-------|
| `400`, `422` | `invalid_request` | A malformed body or parameter, an unusable request or offer, or an invalid selection. A strict refusal of a presentation request carries the OpenID4VP 1.0 §8.5 error code instead |
| `403` | `forbidden` | A cross-origin request, a protected credential or template, or an endpoint disabled on the public demo |
| `404` | `not_found` | An unknown credential, template, request, offer, deferred credential or registration |
| `409` | `conflict` | The request timed out or was answered already, a registration changed meanwhile, or the public demo holds too many revocations |
| `501` | `not_implemented` | An unsupported feature, such as historical status lists |
| `503` | `temporarily_unavailable` | A required part, such as the store, is missing, or too many flows are waiting for the user (see [waiting flows](#waiting-flows)) |
| `500`, `502` | `server_error` | The wallet could not build or deliver the response |
| `504` | `consent_timeout` | Nobody answered the consent dialog in time |

Some errors carry more members. A refusal on findings, such as a strict refusal of a request or an offer, lists them in `findings`, one sentence per entry. `finding_details` lists the same findings as objects with `spec` (such as `ARF`), `rule` (such as `ARF RPRC_22a`), `citation` (the full reference, when it says more than the rule), `url` (a link to the rule, when the specification has anchors), `text` and `group` (`registration` or `protocol`). Results and log entries with `findings` carry `finding_details` too. A log entry also names the subject of its findings in `finding_subject`, such as `Request` or `Issuer`. A failed check of an external status list adds its `uri` and `idx`.

Protocol endpoints for verifiers and issuers answer as their specification defines. Status lists, trusted lists and certificates answer with the same error object when they fail. `/readyz` answers `503` with `status` and `error` (see [health probes](#health-probes)).

### Waiting flows

A flow that waits for the consent dialog or for a sign-in at the issuer counts as waiting until it ends or times out. At most 100 consent dialogs and 100 sign-ins wait at once, 30 of each on a public demo. On a public demo, one browser can also have at most 3 consent dialogs and 3 sign-ins waiting. The `X-Eudi-Owner` header or the session cookie identifies the browser. Requests with neither share one count. Beyond these limits the wallet refuses a new interactive presentation or offer with `503`, `temporarily_unavailable` and a `Retry-After` header. A waiting flow ends after 5 minutes at the latest.

### Presentations and offers

These endpoints run the OID4VP and OID4VCI flows. `wallet accept`, `wallet scan` and the remote URL handler call them. A client that sets `X-Eudi-Owner` owns the consent requests created by the call (see [consent ownership](#consent-ownership)).

| Method | Path | Description | CLI equivalent |
|--------|------|-------------|----------------|
| `POST` | `/api/presentations` | Answer an OID4VP authorization request | `wallet accept <uri>` |
| `POST` | `/api/dc-api` | Answer a Digital Credentials API request | None |
| `POST` | `/api/dc-api/cancel` | End an open call of the browser extension with a reason | None |
| `POST` | `/api/dc-api/refusals` | Log a call refused by the browser extension | None |
| `GET` | `/eudi-dev-dc-api-extension.zip` | Browser extension for the Digital Credentials API, set to this wallet | `wallet extension <dir>` |
| `POST` | `/api/offers` | Accept an OID4VCI credential offer | `wallet accept <uri>` |
| `GET` | `/api/offers/{id}` | State of an offer that waits for the issuer's sign-in | None |
| `DELETE` | `/api/offers/{id}` | Cancel a waiting sign-in. `GET` answers `status` `cancelled` once the flow has ended. Only the browser that started the flow can cancel it | None |
| `GET` | `/api/requests` | Pending consent requests of the caller | None |
| `GET` | `/api/requests/stream` | Server-sent events for consent requests | None |
| `POST` | `/api/requests/{id}/approve` | Approve a consent request | None |
| `POST` | `/api/requests/{id}/deny` | Deny a consent request | None |
| `POST` | `/api/credentials/{id}/refresh` | Renew a credential with its refresh token (see [credential renewal](issuing.md#credential-renewal)) | `wallet refresh <id>` |
| `GET` | `/api/version` | Release and build of the server | None |

The [deferred issuance](#deferred-issuance) endpoints follow up on a deferred offer.

#### Presentation requests

`POST /api/presentations` takes a JSON body:

| Field | Type | Description |
|-------|------|-------------|
| `uri` | string | The authorization request, such as `openid4vp://?client_id=...&request_uri=...`. Required |
| `interactive` | bool | Show the consent dialog and wait for an answer. Without it the API call counts as consent |
| `auto_accept` | bool | Approve without the dialog, even when `interactive` is set |
| `session_transcript` | string | mdoc session transcript for this request: `oid4vp` or `iso`. Default is the server setting `--session-transcript` |

A submitted presentation answers `200` with `status` `submitted`, the verifier's `response` (`status_code`, `body` and `redirect_uri`), the `vp_token_keys` and the debug mode `findings`. A `redirect_uri` from the verifier also appears at the top level. When no credential matches, the wallet sends the verifier an error response and answers `200` with `status` `no_match` and that error. A refusal answers `200` with `status` `refused` and the error sent to the verifier. A denied consent answers `200` with `status` `denied`. See [presenting](presenting.md) for the strict and ARF rules.

```bash
curl -X POST http://localhost:8085/api/presentations \
  -H 'Content-Type: application/json' \
  -d '{"uri": "openid4vp://?client_id=...&request_uri=...", "session_transcript": "iso"}'
```

`POST /api/dc-api/create` takes the argument of `navigator.credentials.create()` with the protocol `openid4vci-v1` and answers `{"protocol": "openid4vci-v1", "data": {}}` once the wallet holds or awaits the credential (see [issuance](browser-extension.md#issuance)). Only the extension and clients without an `Origin` header may call it. Web pages get `403`.

`POST /api/dc-api` takes the argument of `navigator.credentials.get()`: `{"digital": {"requests": [{"protocol": "...", "data": {...}}]}}`. The protocol is one of the OpenID4VP Digital Credentials API protocols. The answer is the API result for the page: `{"protocol": "...", "data": {...}}`. The wallet binds the presentation to the `Origin` of the request. The [browser extension](browser-extension.md) sends the page origin in `X-Eudi-Caller-Origin`, because its own requests carry the extension's origin. The wallet reads that header only from requests with an extension origin or without an `Origin`. The endpoint accepts cross-origin requests. The extension also cancels calls and reports refused calls. See [wallet interface](browser-extension.md#wallet-interface).

#### Credential offers

`POST /api/offers` takes a JSON body:

| Field | Type | Description |
|-------|------|-------------|
| `uri` | string | The credential offer, such as `openid-credential-offer://?credential_offer_uri=...`. Required |
| `tx_code` | string | Transaction code of a pre-authorized code offer |
| `credential_configuration_id` | string | The configuration to request when the offer lists several. Default is the first |
| `interactive` | bool | Show the consent dialog and wait for an answer |
| `notification` | object | The body of [`/api/next-notification`](#one-shot-notification-override) for this offer |

The wallet answers `200` with the issued credential: `credential_id`, `format`, `issuer`, the `verification_status` and `findings`. `notification` names the event the issuer accepted. With `credential_failure` or `credential_deleted` the answer has `discarded` `true` and no `credential_id`. A deferred credential answers `202` with `pending`, `transaction_id` and `retry_interval`. An offer that needs a sign-in at the issuer answers `202` with `status` `authorization_required`, the `authorization_url` and an `offer_id`. Poll `GET /api/offers/{offer_id}` until its `status` is `completed`, `deferred` or `failed` (see [sign-in during issuance](issuing.md#sign-in-during-issuance)).

#### Consent requests

`GET /api/requests` lists the pending consent requests. Each has `id`, `type` (`presentation`, `issuance` or `issuance_presentation`), `client_id`, `matched_credentials`, `credential_options` and `mine`. A presentation with [transaction data](presenting.md#transaction-data) also has `transaction_data`, each entry with its `type`, `credential_ids` and `data`. `transaction_labels` maps a credential id to the UI labels of its SCA Attestation, by transaction type and UI element (EUDI TS12 v1.0.1 §3.3.3). `transaction_claims` maps the credential id of an SCA Attestation to the payload parameters of each transaction, in the order of `transaction_data`. A parameter has `name`, `description`, `value` and `visualisation` from 1 to 4 (§3.3.1). A delegation entry has `null`. A credential with `key_binding` `true` has a Key Binding JWT, which the transaction data binds to. A presentation has `next_error` when the [error override](#one-shot-error-override) set its error. A presentation through the Digital Credentials API has `dc_api` `true`. Its error response carries only the error code (OpenID4VP 1.0 Appendix A.4). An offer has `offer_details` with the issuer's `notification_endpoint`, and `notification` when an override set the event. `GET /api/requests/stream` sends a `consent` event for each new request, `wallet-error` for a failed flow, `state` when the stored state changes, and `authorize` with the sign-in `url` of an issuer. Only one tab of a browser gets `authorize`. The page sends its tab id in the `X-Eudi-Tab` header when it approves or submits an offer, and in the `tab` query of the stream. An `authorize` event goes to the stream with that tab id. If no stream has that tab id, it goes to the newest stream ([ADR-0011](../adr/0011-a-flow-belongs-to-the-browser-that-started-it.md)).

`POST /api/requests/{id}/approve` takes an optional JSON body:

| Field | Type | Description |
|-------|------|-------------|
| `picks` | object | Credential ID per DCQL query ID. An array of IDs for a query that allows several |
| `set_choices` | array | Index of the chosen option for each `credential_sets` entry |
| `claim_sets` | object | Index of the chosen `claim_sets` entry per query ID |
| `selected_claims` | object | Claim paths to disclose per credential ID |
| `tx_code` | string | Transaction code of an offer |
| `credential_configuration_id` | string | The configuration to request from an offer |
| `notification` | object | The event an offer sends the issuer, like the body of [`/api/next-notification`](#one-shot-notification-override). Without it the offer sends the event of the request's `notification`, or else `credential_accepted` |

Approval answers `200` with `status` `approved`, the verifier's `redirect_uri` and `status_code`, and an `error` when the submission failed. An offer that the chosen notification discards has `discarded` `true`. A deferred credential reports `status` `pending` with `transaction_id` and `retry_interval`. `POST /api/requests/{id}/deny` answers `200` with `status` `denied` and the verifier's `redirect_uri`. Without a body it sends the verifier the request's `next_error`, or else `access_denied`. To send another error, pass the body of [`/api/next-error`](#one-shot-error-override), such as `{"error": "invalid_transaction_data", "error_description": "The amount is too high"}`. A credential offer has no error response, so its deny takes no body. A request that timed out or was answered already returns `409`. When the server starts with `--consent-api=false`, it answers these endpoints only for the web UI and refuses other clients with `403`.

`GET /api/version` returns `version`, `build_id` and, outside the public demo, the `pid` of the server process.

### Credential management

| Method   | Path                    | Body                  | Description                                        | CLI equivalent        |
|----------|-------------------------|-----------------------|----------------------------------------------------|-----------------------|
| `GET`    | `/api/credentials`      | None                  | List stored credentials                            | `wallet list --json`  |
| `GET`    | `/api/credentials/{id}` | None                  | Show one credential (id, format, claims, raw)      | `wallet show <id>`    |
| `GET`    | `/api/credentials/{id}/template` | None         | A [template](../templates.md) for issuing credentials like this one: format, type, claims, always disclosed claims, lifetime and display | None |
| `POST`   | `/api/credentials`      | raw credential string | Import a credential (see [Credential import](#credential-import)) | `wallet import`       |
| `DELETE` | `/api/credentials/{id}` | None                  | Remove a credential by ID (`204` on success)       | `wallet remove <id>`  |
| `DELETE` | `/api/credentials`      | None                  | Remove all credentials (returns `{"deleted": n, "kept_protected": m}`)  | `wallet remove --all` |

```bash
# List credentials, pick one, inspect it, then delete it
curl http://localhost:8085/api/credentials
curl http://localhost:8085/api/credentials/<id>
curl -X DELETE http://localhost:8085/api/credentials/<id>

# Wipe the wallet
curl -X DELETE http://localhost:8085/api/credentials
```

### Credential issuance

`POST /api/issue` issues a credential with the wallet's issuer key and certificate chain and imports it into the wallet. It is the HTTP equivalent of `issue sdjwt|jwt|mdoc --wallet`. All fields except `format` are optional:

| Field             | Type    | Description                                                                                  |
|-------------------|---------|----------------------------------------------------------------------------------------------|
| `format`          | string  | `sdjwt`, `jwt`, or `mdoc`. Required unless a `template` with a format is given               |
| `template`        | string  | Credential template name (see [templates](../templates.md)). Template claims become the base claim set and `claims` overrides individual claims |
| `claims`          | object  | Credential claims (default is a small test claim set, or the PID claim set with `pid`)       |
| `pid`             | bool    | Use the full EUDI PID Rulebook claims (like `--pid`)                                         |
| `omit`            | array   | Top-level claim names to drop from the claim set (like `--omit`)                             |
| `always_disclosed`| array   | Claims issued plainly instead of selectively disclosable, with dotted paths for nested claims (sdjwt only, like `--always-disclosed`) |
| `save_as_template`| string  | Save the resolved issuance parameters as a template with this name after issuing             |
| `catalog`         | object  | Add the saved template to the attestation catalogue with these fields (`name` and `schema`, see [templates](../templates.md#attestation-catalogue)). Needs `save_as_template` |
| `vct`             | string  | SD-JWT/JWT VC type (default is the default PID VCT)                                          |
| `doctype`         | string  | mdoc doc type (default `eu.europa.ec.eudi.pid.1`)                                            |
| `namespace`       | string  | Default namespace for mdoc claims (default is `doctype`). A claim key of the form `namespace:element` places that element in its own namespace instead |
| `exp`             | string  | Expiration duration such as `720h` or `24h` (default `720h`)                                 |
| `nbf`             | string  | Not-before as RFC3339 (`2025-01-15T00:00:00Z`) or relative duration (`-1h`)                  |
| `status_list_uri` | string  | Status list URI to embed. Default is the wallet's own status list when configured. `""` disables it |
| `status_list_idx` | int     | Status list index (default is the next free index on the wallet's status list)               |
| `category`        | string  | Credential category: `pid`, `qeaa`, `pub-eaa`, `eaa` or `unlisted`. Empty (default) takes the category of the template or the catalogue entry, otherwise `eaa` |
| `trust`           | object  | Trusted list and registration metadata stored with the credential type. The fields match the `issue` trust flags: `entitlements`, `trusted_list_type`, `status_determination_approach`, `scheme_type_community_rules`, `scheme_territory`, `trusted_entity_name`, `issuance_service_type`, `revocation_service_type`, `issuance_service_name` and `revocation_service_name` |
| `display`         | object  | Card appearance: `name`, `description`, `background_color`, `text_color`, `logo`, `logo_alt_text`, `background_image` (the `--display-*` flags). Image fields take `embedded:<file>`, a data URI or an http(s) URL. The wallet fetches a linked image once and stores it with the credential. With `--adhoc-display-images` an https link stays a link |
| `display_template`| string  | Template that supplies the logo and background image of the credential (for a form with the template's claims flattened into `claims`) |
| `batch`           | int     | Issue this many copies with distinct holder keys, at most 8. The wallet rotates between them (like `--batch`) |
| `unbound`         | bool    | Issue a bearer credential without a holder key (like `--unbound`). By default the credential is bound to the wallet. Only a query with `require_cryptographic_holder_binding: false` matches an unbound credential. In strict mode an unbound mdoc matches no query |
| `signing_key`     | string  | PEM or JWK private key that signs the credential instead of the wallet issuer key. Requires `signing_cert` (like `--key` with `--cert`). Refused on the public demo |
| `signing_cert`    | string  | PEM certificate chain, leaf first, embedded in the credential (`x5c` or `x5chain`). The leaf must certify `signing_key` and the chain is embedded as given (a chain that includes its self-signed root produces a warning in debug mode and is refused in strict mode). The key and chain replace the signer of the credential category |

The response is `201` with the stored credential (`id`, `format`, `claims`, `raw`, `status_list_idx` when the credential was registered on the wallet's status list, and `template_path` when `save_as_template` was used).

```bash
# Issue an SD-JWT PID into the wallet
curl -X POST http://localhost:8085/api/issue \
  -H 'Content-Type: application/json' \
  -d '{"format": "sdjwt", "pid": true}'

# Issue an mdoc with custom claims that expires in 24 hours
curl -X POST http://localhost:8085/api/issue \
  -H 'Content-Type: application/json' \
  -d '{"format": "mdoc", "claims": {"given_name": "Erika"}, "exp": "24h"}'

# Issue an already-expired credential for negative tests
curl -X POST http://localhost:8085/api/issue \
  -H 'Content-Type: application/json' \
  -d '{"format": "sdjwt", "nbf": "-48h", "exp": "24h"}'
```

### Credential templates

The template endpoints use the same storage backend as the `templates` CLI commands. User templates live under the wallet's `templates/` prefix. See [templates](../templates.md) for the document format.

| Endpoint | Description |
|----------|-------------|
| `GET /api/templates` | List all templates (predefined, stored and from `--templates`), including claims. A template from `--templates` has `configured: true` |
| `GET /api/templates/{name}` | Get one template |
| `GET /api/templates/{name}/display/{field}` | The `logo` or `background_image` of a template, when it is bundled or a data URI |
| `PUT /api/templates/{name}` | Create or replace a user template. The body is a full template document. This endpoint also imports shared templates. A `catalog` object also adds the template to the attestation catalogue (see [templates](../templates.md#attestation-catalogue)). For a template with its own `catalog` object, the object replaces that one (see [catalogue entry in a template file](../templates.md#catalogue-entry-in-a-template-file)) |
| `DELETE /api/templates/{name}` | Delete a user template. Deleting an override of a predefined template restores the predefined version |

`PUT` and `DELETE` answer `409 Conflict` for a template from `wallet serve --templates`. Its file belongs to the operator, and the error shows the file.

```bash
curl -X PUT http://localhost:8085/api/templates/employee-card \
  -H 'Content-Type: application/json' \
  -d '{"format": "sdjwt", "vct": "urn:example:employee", "claims": {"employee_id": "E-1"}, "always_disclosed": ["employee_id"]}'

curl -X POST http://localhost:8085/api/issue \
  -H 'Content-Type: application/json' \
  -d '{"template": "employee-card", "claims": {"employee_id": "E-42"}}'
```

### Transaction templates

Transaction templates are transaction data entries for presentation requests (see [transaction templates](presenting.md#transaction-templates)). User templates live under the wallet's `transaction-templates/` prefix. A template document has `description` and `transaction_data`. The responses add `name` and `predefined`. They add `configured` for a template from `--transaction-templates` and `warnings` for a TS12 entry with findings. A configured template can't be changed or deleted, and the API answers 409. The predefined template `delegation` is listed while Delegate SD-JWT is on.

| Endpoint | Description |
|----------|-------------|
| `GET /api/transaction-templates` | List all transaction templates (predefined and user) |
| `GET /api/transaction-templates/{name}` | Get one transaction template |
| `PUT /api/transaction-templates/{name}` | Create or replace a user template. `transaction_data` must be an object with a `type` |
| `DELETE /api/transaction-templates/{name}` | Delete a user template. Deleting an override of a predefined template restores the predefined version |
| `GET /api/transaction-data-types` | List the transaction data types the wallet knows: the TS12 types with the payload fields of their schema, and the types of `--transaction-data-type`. `hash_algs` lists the supported hash algorithms |

```bash
curl -X PUT http://localhost:8085/api/transaction-templates/refund \
  -H 'Content-Type: application/json' \
  -d '{"description": "A refund", "transaction_data": {"type": "urn:eudi:sca:payment:1", "transaction_data_hashes_alg": ["sha-256"], "payload": {"transaction_id": "R-1", "payee": {"name": "Demo Shop", "id": "DE89370400440532013000"}, "currency": "EUR", "amount": 5}}}'
```

### Certificate export

The CA and TLS endpoints return PEM by default. `?format=jwks` returns the public key and `x5c` chain as JWKS.

| Method | Path                            | Description                                              | CLI equivalent   |
|--------|---------------------------------|----------------------------------------------------------|------------------|
| `GET`  | `/api/certificates/ca`          | Shared wallet CA certificate (PEM)                       | `trust ca-cert` |
| `GET`  | `/api/certificates/ca?format=jwks`  | Shared wallet CA certificate as JWKS                 | `trust ca-cert --jwks` |
| `GET`  | `/api/certificates/tls`         | HTTPS leaf certificate for the wallet's issuer URL (PEM) | `wallet tls-cert` |
| `GET`  | `/api/certificates/tls?format=jwks` | HTTPS leaf certificate as JWKS                       | `wallet tls-cert --jwks` |
| `GET` | `/api/certificates/registrar` | Registrar signing certificate (PEM, `?format=jwks` for JWKS) | |
| `GET` | `/api/certificates/relying-party-access-ca` | Relying party access CA. It signs the access certificates of registered relying parties (PEM, `?format=jwks` for JWKS) | |
| `GET` | `/api/certificates/relying-party-access-ca.der` | The same CA in DER. Access certificates link it as their issuer certificate | |
| `GET` | `/api/certificates/registrar-ca` | Registrar CA. It signs the registrar signing certificate (PEM) | |
| `GET` | `/api/certificates/ca.der` | Root CA certificate as DER | |
| `GET` | `/api/certificates/providers/{role}/{country}.der` | Provider CA certificate as DER | |
| `GET` | `/api/certificates/signers/{sha256}.pem` | Archived signing certificate as PEM | |
| `GET` | `/api/certificates/signers/{sha256}.der` | Archived signing certificate as DER | |

```bash
curl http://localhost:8085/api/certificates/ca > wallet-ca-cert.pem
curl 'http://localhost:8085/api/certificates/tls?format=jwks'
```

Provider roles are the credential categories `pid`, `qeaa`, `pub-eaa` and `eaa`, `wallet` for the wallet provider, `tl-<8 hex digits>` for a credential type with its own trusted list, and `unlisted` for unlisted credentials. Each role has its own provider CA. The country is 2 uppercase letters such as `NL`. Only existing providers can be retrieved. Signing certificate URLs use the SHA-256 fingerprint of the DER certificate and remain available after renewal. JOSE `x5u` uses PEM and COSE `x5u` uses DER. See [test certificates](../test-certificates.md) for the certificate profiles.

### Wallet-initiated issuance

The wallet can request a credential without an offer (OpenID4VCI 1.0 §3.4 and Appendix H.6). **Request credential** in the wallet UI lists the attestation types of the registrar catalogue with their issuers. An entry of the attestation catalogue with an issuer has the same button. The wallet asks for every format the issuer offers under one authorization, so you sign in once.

When a verifier asks for a type the wallet doesn't hold, the consent dialog links to the same list. The new credential then appears in the open dialog. A request that is accepted automatically gets `no_match`. A Digital Credentials API request doesn't offer this, because the issuer sign-in would hide its window.

The wallet knows the demo issuer and each registered service or catalogue entry with a `credentialIssuer` URL. On a public demo an issuer appears only on its own catalogue entry.

```bash
curl http://localhost:8085/api/issuance

curl -X POST http://localhost:8085/api/issuance \
  -H 'Content-Type: application/json' \
  -d '{"issuer": "http://localhost:8085/issuer", "credential_configuration_ids": ["demo-ticket"]}'

curl -X POST http://localhost:8085/api/issuance \
  -H 'Content-Type: application/json' \
  -d '{"issuer": "https://issuer.example", "attestation": "<catalogue id>"}'
```

| Method | Path            | Purpose                                       |
| ------ | --------------- | --------------------------------------------- |
| `GET`  | `/api/issuance` | List the attestation types with their issuers |
| `POST` | `/api/issuance` | Request credential configurations             |

`GET` answers `{"credentials": [...], "loading": false}` at once and never waits for an issuer. The wallet reads issuer metadata in the background and keeps it for a minute (5 seconds for the demo issuer and the issuers of `--catalog`). While `loading` is `true`, an issuer has not answered for the first time. Ask again to get the rest. If a later read fails, the wallet keeps the last answer. An issuer set as `credentialIssuer` on a catalogue entry is always listed. Until its metadata shows the type, `credential_configuration_ids` is empty. Send `attestation` with the entry's ID and the same issuer instead. The wallet then asks the issuer and answers `422` if it doesn't offer the type or `502` if it can't read the metadata.

`POST` answers like `POST /api/offers`. If the issuer asks the user to sign in, the answer is `202` with `authorization_url` and `offer_id`. Open the URL, then read `GET /api/offers/{offer_id}`. Each issuer in the list has one configuration per format. Send them all, because ARF ISSU_12a asks for all formats. If the issuer then asks for a presentation, the wallet asks for consent as usual. The result of each further configuration is in `additional`. A format that failed has an `error` there. The other formats stay in the wallet.

### Certificate revocation

You can revoke any certificate issued by this wallet, such as a provider signing certificate or a provider CA. It then appears on the CRL of its issuer. You can't revoke a self-signed certificate. [Withdraw it](#withdrawing-a-trusted-list-entry) from the trusted list instead. A credential signed with a revoked certificate stays in the wallet.

```bash
curl -X POST http://localhost:8085/api/certificates/revocations \
  -H 'Content-Type: application/json' \
  -d '{"certificate": "-----BEGIN CERTIFICATE-----\n...", "reason": 1}'
```

`reason` is an optional CRL reason code (RFC 5280 §5.3.1).

| Method   | Path                                     | Purpose                                     |
| -------- | ---------------------------------------- | ------------------------------------------- |
| `GET`    | `/api/certificates/revocations`          | List the revoked certificates               |
| `POST`   | `/api/certificates/revocations`          | Revoke a certificate                        |
| `DELETE` | `/api/certificates/revocations/{serial}` | Take a certificate off its CRL              |

The credential list has a `certificate_status` for each credential. Its `status` is `valid`, `revoked`, `expired`, `unchecked` or `none` (no CRL). This reads only the revocations of this wallet. `unchecked` means that a certificate has a CRL of another issuer. `GET /api/credentials/{id}/certificate-status` then reads those CRLs, and `status` can also be `unknown` (a CRL can't be read). `problems` names the reason. **Check status** on the credential card does the same. The public demo reads at most 4 CRL addresses for a credential.

With memory storage, revocations and withdrawals end with the restart. With a stable [seed](../wallet.md#seeded-keys), the CAs keep their keys and subjects. A certificate from before the restart can be revoked again, and the new CRLs verify against the old CA certificates.

`GET /api/credentials/{id}/certificates` lists the chain. If the credential's catalogue entry links a trusted list and the wallet has read it, the chain ends with the trust anchor from that list. This entry has `anchored_by`, the URL of the list.

You can also do this in the wallet UI. Click **Certificates** on a credential to see its certificate chain. **Open in decoder** shows the content of a certificate. The dialog also lets you revoke the certificates of this wallet and withdraw its CAs. `GET /api/credentials/{id}/certificates` returns the same list.

On the public demo, `POST` revokes only the signing certificate of an attestation provider (EAA, QEAA or Pub-EAA). `revocable` in the certificate list shows which ones qualify. Everyone shares these certificates, so a revocation affects every credential signed with that certificate. The public demo keeps at most 100 revocations. Anyone can undo it, and the next reset removes it.

The demo verifier checks the CRLs of a presented credential. It rejects a credential with a revoked certificate in its chain. If it can't read a CRL, it shows a warning and still accepts the credential. The consent dialog warns you when a selected credential has a certificate revoked by this wallet. It reads no CRLs, so it does not warn about certificates revoked by other issuers.

### Withdrawing a trusted list entry

You can remove a certificate from the wallet's own trusted lists. This is how a list operator removes a trust anchor. The next published list no longer contains it, and its sequence number goes up. The lists name the provider CAs, so a verifier then rejects every certificate the CA issued. On a Pub-EAA providers list the service stays, with the status `withdrawn`.

```bash
curl -X POST http://localhost:8085/api/trust/withdrawals \
  -H 'Content-Type: application/json' \
  -d '{"certificate": "-----BEGIN CERTIFICATE-----\n..."}'
```

| Method   | Path                          | Purpose                                 |
| -------- | ----------------------------- | --------------------------------------- |
| `GET`    | `/api/trust/withdrawals`      | List the withdrawn certificates         |
| `POST`   | `/api/trust/withdrawals`      | Withdraw a certificate                  |
| `DELETE` | `/api/trust/withdrawals/{id}` | Put a certificate back on its list      |

The public demo blocks `POST` and `DELETE`.

### CRL faults

You can make the CRL endpoints fail to test a CRL client. A fault applies to every CRL of this server and stays until you clear it. It is kept in memory, so a restart clears it too.

```bash
curl -X PUT http://localhost:8085/api/crl/fault \
  -H 'Content-Type: application/json' \
  -d '{"fault": "unavailable", "next_update_seconds": 60}'

curl -X DELETE http://localhost:8085/api/crl/fault
```

| `fault`         | Effect                                                      |
| --------------- | ----------------------------------------------------------- |
| `unavailable`   | The endpoint answers `503`                                  |
| `hang`          | The endpoint answers `503` after 2 minutes                  |
| `expired`       | The CRL has a `nextUpdate` in the past                      |
| `bad-signature` | The CRL is signed with the wrong key                        |

`next_update_seconds` sets the `nextUpdate` of the CRL (default 7 days). You can set it without a `fault`. `GET /api/crl/fault` returns the current fault. You can also set a fault under **Settings** > **Error simulation** in the wallet UI. The public demo blocks `PUT` and `DELETE`.

### Issuer metadata and trusted lists

These endpoints are available on both wallet ports.

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/.well-known/jwt-vc-issuer` | Public credential signing keys, one for each trusted list and one for unlisted credentials |
| `GET` | `/.well-known/openid-credential-issuer` | Wallet issuer metadata |
| `GET` | `/.well-known/openid-credential-issuer/issuer` | Demo issuer metadata, when the demo is enabled |
| `GET` | `/api/trustlist` | Default signed trusted list |
| `GET` | `/api/trustlists` | Available trusted lists and their URLs |
| `GET` | `/api/trustlists/{id}` | The signed trusted list `{id}` |
| `GET` | `/api/trustlist/history` | Sequence numbers and URLs of saved default trusted lists |
| `GET` | `/api/trustlist/history/{sequence}` | One saved default trusted list |
| `GET` | `/api/trustlists/{id}/history` | Sequence numbers and URLs of the saved instances of the list `{id}` |
| `GET` | `/api/trustlists/{id}/history/{sequence}` | One saved instance of the list `{id}` |
| `GET` | `/api/trustlists/lists` | The [list of trusted lists](serve.md#list-of-trusted-lists) |
| `GET` | `/api/trust` | Providers and external lists added to the trusted lists. A readable external list has its `type` (LoTEType). `direct` is `true` when the wallet uses lists of that type without a catalogue entry |
| `POST` | `/api/trust/entities` | Put a provider on one of the lists: `list`, `name` and `certificates` (PEM) |
| `DELETE` | `/api/trust/entities/{id}` | Take a provider off its list |
| `GET` | `/api/trust/lists/document?url=<url>` | An external list as read by the wallet. The URL must be on the wallet's list of trusted lists |
| `POST` | `/api/trust/lists` | Put an external list on the list of trusted lists: `url` |
| `DELETE` | `/api/trust/lists?url=<url>` | Take an external list off |

Issuer metadata is JSON by default. An `Accept` header that ranks `application/jwt` above `application/json` selects metadata signed with the access certificate key. Its `issuer_info` holds the registration certificate of the [demo issuer](registrar.md#demo-issuer-and-verifier). If you revoke that certificate in the registrar, the next metadata carries a new one.

Trusted lists contain service certificates and provider CAs. A separate list operator key signs them. History preserves each published JWT. Changed content or an expired instance advances the sequence number. See [trusted lists](serve.md#trusted-lists) for the list IDs, added providers and lists, and discovery.

### Registrar

These endpoints are available on both wallet ports. Anyone with access to the wallet can register, change and delete relying parties, as with credentials. All `GET` endpoints under `/api/registrar/wrp` and `PUT /api/registrar/wrp` answer with a JWT signed by the registrar (`application/jwt`). Its payload has `iss`, `iat` and `data`. Send `Accept: application/json` without `application/jwt` to get the payload unsigned. See [registrar](registrar.md#registrar-api). The [registrar API walkthrough](registrar-api.md) shows how to register a verifier and an issuer with curl and use their certificates.

`PUT /api/registrar/wrp` and `PUT /api/catalog/schemas/{id}` have no CLI command.

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/registrar/wrp` | Search relying party registrations (TS05 v1.5). With `serviceidentifier` and `isolateService=true` each record contains only that service |
| `GET` | `/api/registrar/wrp/{identifier}` | One registration |
| `GET` | `/api/registrar/wrp/{identifier}/services/{serviceidentifier}` | One service of a registration |
| `GET` | `/api/registrar/wrp/check-intended-use` | Check whether an intended use matches the given parameters, all optional, including `policyurl`. Answers `404` for an unknown `identifier` |
| `POST` | `/api/registrar/wrp` | Register a relying party |
| `PUT` | `/api/registrar/wrp` | Replace a registration and answer the stored registration in `data`. If an intended use or a service changes or is missing, its certificates are revoked |
| `DELETE` | `/api/registrar/wrp/{identifier}` | Delete a registration |
| `POST` | `/api/registrar/enrolments` | Register a relying party and issue its certificates in one step |
| `PUT` | `/api/registrar/enrolments` | Change a registration and issue its certificates in one step |
| `POST` | `/api/registrar/access-certificates` | Issue an access certificate for a CSR of a registered relying party |
| `POST` | `/api/registrar/registration-certificates` | Issue a registration certificate for a registered intended use (answers `verifierInfo`) or an issuer service (answers `issuerInfo`). Answers `409` if the registration changed in the meantime |
| `GET` | `/api/registrar/registration-certificates` | Status list entries of the issued registration certificates. A current certificate comes with its `verifierInfo` or `issuerInfo` value |
| `POST` | `/api/registrar/registration-certificates/status` | Revoke or activate registration certificates |
| `GET` | `/api/registrar/status-list` | Status list of the registration certificates |
| `GET` | `/api/catalog/schemas` | Catalogue of attestations (EC TS11 v1.0), signed and paged |
| `GET`, `PUT`, `DELETE` | `/api/catalog/schemas/{id}` | One attestation schema |
| `GET` | `/api/catalog/schemas/{id}/{format}` | The schema behind a schema URI |
| `GET`, `POST` | `/api/catalog/attestations` | List the catalogue with names, types and the `category` of each entry (`GET`) or add an entry (`POST`). `template` marks an entry of a template and `operator` an entry of [`wallet serve --catalog`](serve.md#pre-registered-catalogue-entries) |
| `GET` | `/api/catalog/categories` | The credential categories with their label, entitlement, trust rule and level of security |
| `GET` | `/api/catalog/schema-options` | The levels of security (`attestationLoS`) and holder bindings (`bindingType`) of a catalogue entry, with their labels |
| `GET` | `/privacy-policy`, `/support`, `/supervisory-authority`, `/rulebook` | Placeholder pages for the default privacy policy, support, supervisory authority and rulebook URLs |

### One-shot error override

Pre-program the wallet to return an error for the next presentation request. The override applies only to a request that passes validation, and only once. In auto-accept mode, and for requests sent through the API, the wallet answers with the error right away. In interactive mode the override waits for the next consent dialog, and the dialog shows the error as its answer. **Send error** sends it, and **Approve** still presents the credentials. A presentation that an issuer asks for during issuance works the same way. The wallet then sends the error to the issuer in `openid4vp_response` (OpenID4VCI 1.1 §6.2.1.1).

**Set override:**

```bash
curl -X POST http://localhost:8085/api/next-error \
  -H 'Content-Type: application/json' \
  -d '{"error": "access_denied", "error_description": "User denied consent"}'
```

In auto-accept mode the next OID4VP authorization request returns the configured error:

```json
{
  "status": "error",
  "error": "access_denied",
  "error_description": "User denied consent"
}
```

Strict mode with `--arf` answers the same way when it refuses a request signed with a trusted access certificate. The wallet sends the verifier `access_denied` for ARF findings alone, and the OpenID4VP 1.0 §8.5 code, such as `invalid_request` or `invalid_transaction_data`, when the request also breaks OpenID4VP (RFC 6749 §4.1.2.1). The API answers with `"status": "refused"`. For ARF findings alone the `error_description` starts with "The request does not meet the ARF rules" and lists the findings. A request without an access certificate gets HTTP 400 like any invalid request, and the verifier gets no answer (see [presenting](presenting.md)).

**Clear override without consuming:**

```bash
curl -X DELETE http://localhost:8085/api/next-error
```

An override belongs to the session cookie and the `X-Eudi-Owner` header of the call that set it. Only flows with that cookie or that owner use it, so visitors of a shared wallet keep their overrides apart. The browser extension has its own `X-Eudi-Owner`, so its flows use an override only when it was set with that header or without an owner. An override set without either, such as from curl or CI, applies to the next flow of any caller. A flow takes its own override first. An override of a browser expires after 10 minutes, and one without an owner stays until a flow uses it. `DELETE` clears the override of the caller. A public demo refuses both endpoints with `403`.

| Method   | Path              | Body                                                        | Description                |
|----------|-------------------|-------------------------------------------------------------|----------------------------|
| `POST`   | `/api/next-error` | `{"error": "...", "error_description": "..."}`              | Set one-shot error override |
| `DELETE` | `/api/next-error` | None                                                        | Clear override              |

### One-shot notification override

After a credential offer the wallet tells the issuer's Notification Endpoint what it did with the credential (OpenID4VCI 1.0 §11). By default the event is `credential_accepted`, or `credential_failure` when the wallet could not store the credential. The override picks the event for the next offer:

```bash
curl -X POST http://localhost:8085/api/next-notification \
  -H 'Content-Type: application/json' \
  -d '{"event": "credential_failure", "event_description": "Storage is full"}'
```

`event` is `credential_accepted`, `credential_failure` or `credential_deleted`. `event_description` is optional and allows printable ASCII without `"` and `\` (§11.1). With `credential_failure` or `credential_deleted` the wallet receives the credential and does not keep it. A deferred credential gets the event when the wallet collects it. In auto-accept mode, and for offers sent through the API, the next offer uses the override. In interactive mode the consent dialog shows it as its choice, and the user still decides. An issuer without a Notification Endpoint gets nothing, and the activity log notes the skipped event. A renewal always sends `credential_accepted`. Like the error override, it belongs to the caller that set it.

| Method   | Path                     | Body                                          | Description                        |
|----------|--------------------------|-----------------------------------------------|------------------------------------|
| `POST`   | `/api/next-notification` | `{"event": "...", "event_description": "..."}` | Set one-shot notification override |
| `DELETE` | `/api/next-notification` | None                                          | Clear override                     |

### Preferred credential format

When a DCQL query matches both SD-JWT and mdoc credentials, the preferred format setting decides which format is presented.

**Set preference:**

```bash
curl -X PUT http://localhost:8085/api/config/preferred-format \
  -H 'Content-Type: application/json' \
  -d '{"format": "dc+sd-jwt"}'
```

**Clear preference:**

```bash
curl -X PUT http://localhost:8085/api/config/preferred-format \
  -H 'Content-Type: application/json' \
  -d '{"format": ""}'
```

| Method | Path                           | Body                    | Description                    |
|--------|--------------------------------|-------------------------|--------------------------------|
| `GET`  | `/api/config`                  | None                    | Full instance introspection document (see [Introspection](#introspection)) |
| `GET`  | `/api/news`                    | None                    | The news of a public demo as `{"id", "html"}`, 404 without `--news-file`. `/api/config` reports its `news_id` |
| `PUT`  | `/api/config/preferred-format` | `{"format": "dc+sd-jwt"}`  | Prefer SD-JWT when multiple match |
| `PUT`  | `/api/config/preferred-format` | `{"format": "mso_mdoc"}`   | Prefer mdoc when multiple match   |
| `PUT`  | `/api/config/preferred-format` | `{"format": "jwt_vc_json"}` | Prefer JWT VC when multiple match |
| `PUT`  | `/api/config/preferred-format` | `{"format": ""}`            | Clear preference (default)        |
| `PUT`  | `/api/config/auto-accept`      | `{"enabled": true}`         | Approve every presentation and offer without a consent prompt, until the process restarts. `false` restores the consent prompt. Refused on the public demo |

The wallet refuses any other format. The preference can also be set at startup via `--preferred-format`:

```bash
eudi wallet serve --auto-accept --pid --preferred-format dc+sd-jwt
```

### Credential import

Credentials can be imported at runtime via `POST /api/credentials`. The body is the raw credential string. Supported formats:

| Format | Detection | Stored as |
|--------|-----------|-----------|
| SD-JWT | Contains `~` separator | `dc+sd-jwt` |
| Plain JWT | 3-part JWT without `~` | `jwt_vc_json` |
| mdoc | CBOR-encoded | `mso_mdoc` |

Plain JWT VCs are presented without changes (no selective disclosure, no KB-JWT). Use `"format": "jwt_vc_json"` in DCQL queries to match them.

DID issuer keys cannot be resolved. Credentials whose `kid` or `iss` starts with `did:` are imported with an unverified issuer signature. Status list signatures using DID keys also remain unverified. Supported key sources are x5c chains and SD-JWT VC issuer metadata ([ADR-0013](../adr/0013-only-the-eudi-stack-is-supported.md)).

The DID appears in the activity log and the summary's `issuer_key_did` field. `eudi validate --haip` also reports it as a finding.

A credential bound to a holder key requires that private key for presentation. Importing a credential issued to another wallet does not transfer the key. The wallet reports the mismatch in its activity log, CLI warnings, the credential card and the summary's `key_binding_not_held` field.

```bash
# Import an SD-JWT
curl -X POST http://localhost:8085/api/credentials \
  -d 'eyJhbGciOiJFUzI1NiJ9.eyJ2Y3QiOiJ...~eyJhbGci...~'

# Import a plain JWT VC
curl -X POST http://localhost:8085/api/credentials \
  -d 'eyJhbGciOiJFUzI1NiJ9.eyJ2Y3QiOiJ...'
```

### Status list

PID credentials from `wallet serve --pid` carry a `status.status_list` claim pointing to the wallet's HTTPS status list endpoint. `--status-list` enables this for other generated credentials. With it the demo issuer also adds the reference to a credential requested without an offer, such as one from **Request credential**. An offer sets the reference with its own status option. The URI in the credential is `https://<host>:<port+1>/api/statuslist`.

The default issuer URL is `https://localhost:<port+1>`. It serves `/.well-known/jwt-vc-issuer`, signed or unsigned `/.well-known/openid-credential-issuer` metadata, and `/api/registrar/wrp` registration data. Certificates use the shared wallet CA.

If the verifier runs in Docker (or anywhere else without access to `localhost`), use `--docker` (or `--base-url` for a custom URL) so the status list URL and the issuer metadata host are reachable:

```bash
# Verifier on the same host
eudi wallet serve --pid

# Verifier in Docker (shortcut for --base-url http://host.docker.internal:<port>)
eudi wallet serve --pid --docker

# Custom base URL
eudi wallet serve --pid --base-url http://my-host:8085
```

Change the status of a credential at runtime:

```bash
# Revoke a credential (status=1)
curl -X POST http://localhost:8085/api/credentials/<id>/status \
  -H 'Content-Type: application/json' \
  -d '{"status": 1}'

# Un-revoke (status=0)
curl -X POST http://localhost:8085/api/credentials/<id>/status \
  -H 'Content-Type: application/json' \
  -d '{"status": 0}'

# Resolve the current status (from the wallet's own list, or by fetching an
# external status list referenced by the credential)
curl http://localhost:8085/api/credentials/<id>/status
```

The endpoint accepts any Status Type from 0 to 255, for example SUSPENDED (`2`) or an application specific value. The published list carries the exact value. Its width is 1, 2, 4 or 8 bits, depending on the largest status in the list (the issuer's choice under section 7).

The GET response contains `status`, `managed`, `uri`, `idx`, and `source` (`wallet` for the wallet's own list, `remote` for a fetched external list). For an external list it adds `signatureInfo`, `trustAnchored`, `warnings` and `haipFindings`. It returns 404 for credentials without any status list reference, 422 for a malformed reference, and 502 when an external status list cannot be fetched. HAIP 1.0 §6.1 requires an `x5c` header on the status list token. Without it, a wallet in strict mode with `--haip` answers 422. Otherwise the finding is listed in `haipFindings`.

Credential listings (`GET /api/credentials` and `GET /api/credentials/{id}`) include a `status` object for credentials that carry a status list reference: `uri` and `idx` from the credential, `managed` (true when the entry is on this wallet's own status list), and the current `status` value for managed entries.

### Delegations

A credential with [delegation records](presenting.md#delegation-records) has a `delegations` object in both listings. `active` counts the delegations that have not ended, and `total` counts all records. `GET /api/credentials/{id}` adds `records`, the active ones first:

```json
{
  "active": 1,
  "total": 1,
  "records": [
    {
      "id": "0f3c1c1e9a5b4d7e",
      "name": "EUDI Dev Demo Verifier",
      "client_id": "x509_hash:Zq1...",
      "aud": "x509_hash:Zq1...",
      "format": "dSD-JWT+KB",
      "signed_at": "2026-11-15T10:00:00Z",
      "disclosed": ["given_name"],
      "expired": false,
      "expires_at": "2026-11-15T11:00:00Z",
      "delegates": [
        {
          "key_thumbprint": "aISfTcr9M_Zd09AXGAAeFxnLbFY6lBa87UN515wm5d4",
          "jwk": { "kty": "EC", "crv": "P-256", "x": "...", "y": "..." },
          "payload": { "purpose": "Order office supplies", "max_amount": 250, "currency": "EUR", "exp": 1794740400 },
          "expires_at": "2026-11-15T11:00:00Z",
          "limits": [
            { "name": "currency", "value": "EUR" },
            { "name": "max_amount", "value": "250" },
            { "name": "purpose", "value": "Order office supplies" }
          ]
        }
      ],
      "chain": "<dSD-JWT>"
    }
  ]
}
```

`expires_at` of a record is the latest `exp` of its delegates. It is absent when a delegate has no `exp`, and the record then never expires. `revoked` is present and `true` only when the credential is revoked on the wallet's own status list. That ends every delegation of the credential. `limits` lists the claims of the Delegate Payload other than `cnf`, `exp`, `nbf` and `iat`. A credential without records has no `delegations` object.

`GET /api/statuslist` serves the Status List Token on both wallet ports. `Accept: application/statuslist+cwt` selects CWT. Other requests receive JWT, including requests that prefer both formats equally. The endpoint enables CORS for browser clients (section 8.1). Historical queries with `time` return `501` because the wallet keeps no history (section 8.4).

```bash
curl -H 'Accept: application/statuslist+jwt' http://localhost:8085/api/statuslist
curl -H 'Accept: application/statuslist+cwt' http://localhost:8085/api/statuslist --output statuslist.cwt
```

The wallet and `eudi validate` read both forms. When they resolve a credential's status reference, they request both media types and parse the returned format.

`GET /api/crl` serves the root CA's DER certificate revocation list (`application/pkix-crl`). `GET /api/crl/providers/{role}/{country}` serves a provider CA's CRL. Generated signing certificates point to their provider's CRL. Certificates signed directly by the root, such as the status and trusted list signers, use `/api/crl`. These lists are empty and freshly signed with a week of validity. Credential revocation uses the status list.

### Deferred issuance

An issuer that cannot issue a credential immediately returns a transaction id. The wallet polls for the credential in the background. `wallet deferred` uses these endpoints:

| Method   | Path                          | Description                                                       | CLI equivalent              |
|----------|-------------------------------|-------------------------------------------------------------------|-----------------------------|
| `GET`    | `/api/deferred`               | List pending deferred credentials, with attempt counts           | `wallet deferred`           |
| `POST`   | `/api/deferred/{id}/collect`  | Poll the issuer now instead of waiting for the next attempt      | `wallet deferred check <id>`   |
| `DELETE` | `/api/deferred/{id}`          | Stop polling for one credential (returns the issuer and transaction id of the removed entry, `404` when the id is unknown) | `wallet deferred abandon <id>` |

```bash
curl http://localhost:8085/api/deferred
curl -X POST http://localhost:8085/api/deferred/<id>/collect
```

### Activity log

Each activity log entry has a timestamp, category (`presentation`, `issuance`, `management`), description, success flag and structured `details`.

A payload with `"truncated": true` has a cut-off body, so its token can't open in the decoder.

`GET /api/log` returns the log format used by the CLI. The web UI uses `GET /api/log?view=activity` for the full protocol requests and responses. Encrypted exchanges include plaintext and the encrypted wire value. Summaries add context, such as selected disclosure paths.

| Method   | Path       | Description                                     | CLI equivalent |
|----------|------------|--------------------------------------------------|----------------|
| `GET`    | `/api/log` | The persisted activity log, newest last          | `wallet logs`  |
| `DELETE` | `/api/log` | Clear the log (`204`). The public demo returns `403` | None           |

```bash
curl http://localhost:8085/api/log
curl -X DELETE http://localhost:8085/api/log
```

### Last error

The UI fetches this on page load, so it reports failures that occurred while no page was open. When the wallet sends the browser to the verifier's `redirect_uri` after a refused presentation, it drops the error. The verifier's page shows the outcome. A wallet page that is already open still shows the error. `GET` always returns `200`, with `null` when there is no error.

| Method   | Path         | Description                                        |
|----------|--------------|-----------------------------------------------------|
| `GET`    | `/api/error` | The last error (`message` and `detail`), or `null` |
| `DELETE` | `/api/error` | Clear it                                            |

### Decoder

The wallet serves the [decoder](../decoder.md) at `/decoder`. Its validation API is `POST /decoder/api/validate` (see [validation API](../decoder.md#validation-api)).

### Health probes

Both endpoints answer `{"status": "ok"}` with `200`. They also answer under a [path prefix](../reverse-proxy.md).

| Method | Path       | Description                                                                                                  |
|--------|------------|--------------------------------------------------------------------------------------------------------------|
| `GET`  | `/healthz` | Liveness. Answers while the server runs, even when storage is down |
| `GET`  | `/readyz`  | Readiness. Reads from the storage backend and answers `503` with an `error` when that fails (for example an unreachable Postgres) |

### Encrypted request objects (`request_uri_method=post`)

OID4VP 1.0 §5.10 lets the wallet send its capabilities and a public encryption key to the verifier. The verifier can then encrypt the request object for that wallet.

When `request_uri_method=post`, the wallet sends 2 form parameters to `request_uri`:

- `wallet_metadata` describes supported credential formats, response types and modes, signing and encryption algorithms, and the public encryption key in `jwks`.
- `wallet_nonce` is a random nonce that the verifier can echo in its request object.

The wallet accepts a signed or unsecured request JWT, or decrypts a JWE using ECDH-ES with A128GCM or A256GCM. If the response contains `wallet_nonce`, it must match the sent value. An omitted nonce is accepted and logged because the parameter is optional.

`--require-encrypted-request` rejects request objects returned without encryption:

```bash
eudi wallet serve --auto-accept --pid --require-encrypted-request
```

### Example: E2E test flow

```bash
# 1. Start wallet in headless mode with both PID formats
eudi wallet serve --auto-accept --pid --preferred-format dc+sd-jwt &

# 2. Import an additional credential
curl -X POST http://localhost:8085/api/credentials -d @credential.txt

# 3. Run normal presentation (succeeds, uses SD-JWT)
curl -X POST http://localhost:8085/api/presentations \
  -H 'Content-Type: application/json' \
  -d '{"uri": "openid4vp://authorize?..."}'

# 4. Pre-program an error for the next request
curl -X POST http://localhost:8085/api/next-error \
  -H 'Content-Type: application/json' \
  -d '{"error": "access_denied", "error_description": "Simulated denial"}'

# 5. Next presentation returns the error (consumed after one use)
curl -X POST http://localhost:8085/api/presentations \
  -H 'Content-Type: application/json' \
  -d '{"uri": "openid4vp://authorize?..."}'

# 6. Switch to mdoc preference
curl -X PUT http://localhost:8085/api/config/preferred-format \
  -H 'Content-Type: application/json' \
  -d '{"format": "mso_mdoc"}'

# 7. Next presentation uses mdoc instead of SD-JWT
curl -X POST http://localhost:8085/api/presentations \
  -H 'Content-Type: application/json' \
  -d '{"uri": "openid4vp://authorize?..."}'
```

## Remote control

In remote mode, CLI commands use a running wallet's REST API. This covers credential management, issuance, renewal, deferred issuance, logs, presentations, trusted lists, certificate export, configuration and templates. `wallet logs --follow` remains local-only. `serve` and URL handler registration run locally. `scan` captures locally and sends the detected flow to the selected wallet.

```bash
# Switch management to a running instance (persisted until switched back)
eudi wallet use http://localhost:8085
eudi wallet list                     # lists the remote wallet's credentials
eudi issue sdjwt --wallet --template german-pid-sdjwt   # issues on the remote wallet
eudi wallet use local                # back to the local store

# One-off remote target without switching
eudi wallet list --remote http://localhost:8085

# Inspect the managed wallet (remote: the /api/config introspection document)
eudi wallet info
```

Remote commands print the same output as local ones. `eudi wallet use` (without arguments) or `eudi wallet info` shows which wallet is managed. In remote mode templates resolve against the remote instance's template directory. `wallet use <url>` verifies the target is reachable before persisting it (in `~/.eudi-dev/remote.json`, or `$EUDI_DEV_HOME/remote.json` when the environment variable is set).

#### Version compatibility

Every instance reports its release on `GET /api/version` (`version`, alongside `build_id`). `wallet use <url>` compares the CLI release with the instance release by semantic versioning:

- A differing major release is refused. `--force` selects it anyway.
- Minor and patch differences are accepted.
- A development build on either side, or an instance too old to report a version, skips the check.

The instance version is shown when a target is selected, in the `VERSION` column of `wallet ps` (and the `version` field of its `--json` output), and in the automatic routing notice below. `wallet ps` marks an incompatible instance with `(!)` and explains it on stderr.

### Automatic routing (single writer)

When a live instance serves the same wallet directory and no remote target is configured, the CLI routes commands through that instance's REST API. It prints `Routing through the running wallet instance <url>`, the release and the process ID to stderr. Version incompatibilities are reported there as well.

Use `--remote local` to bypass routing and access storage directly. While a server is running, prefer routing so the server sees each change immediately.

A running or remote wallet keeps its own store. A command that manages it refuses `--storage`, `--templates-dir` and `--seed`. A remote target from `--remote` or `wallet use` also refuses `--wallet-dir`. Add `--remote local` to use the local store with these flags.

A routed command uses the settings of the running wallet for every step of a flow, including a credential collected later. It refuses a conformance flag with a different value, such as `--mode strict` on a wallet in debug mode. A flag with the wallet's own value passes. A `--relying-party-ca`, `--trusted-list-ca` or `--trusted-list` value already trusted by the wallet passes too. Set the mode, HAIP, ARF, key attestation level and transaction data on `wallet serve` or with `PUT /api/config/conformance`. Put CAs and lists on the wallet's trusted lists with `trust`. `trust add-ca --list trusted-list-ca` adds the CA of a list operator. The outbound flags `--tls-verify`, `--tls-ca` and the proxy flags follow the same rule on every routed command.

The running wallet answers on its own address and signs with its own issuer. So `wallet accept` and `wallet scan` refuse `--port` and `--docker`, and `issue --wallet` refuses `--iss` and a `--key` without `--cert`.

`wallet info` compares a running instance's configuration with the wallet file and warns when they differ (the file changed after the server started). Restarting `wallet serve` reloads the file.

### Instances

```bash
eudi wallet ps                       # list running instances (URL, version, pid, wallet dir)
eudi wallet use http://localhost:18924
eudi wallet kill 18924               # stop by port, pid, or URL
eudi wallet kill --all               # stop every running instance
```

Each server registers in `~/.eudi-dev/instances/` and removes its entry on shutdown. Discovery removes an entry only when its process has exited. It asks each instance for its release and build ID through `GET /api/version`. An instance whose process runs but does not answer stays listed without a version, and commands for its wallet directory still route to it. `wallet kill` requests shutdown through the API and falls back to SIGTERM for unresponsive local processes.

Discovery includes local instances and the active remote target. A responding remote target appears with source `active`. The `ACTIVE` column marks the wallet currently managed by the CLI, including automatically routed local instances. JSON output uses the `active` field. An unreachable remote target produces a warning.

### Introspection

`GET /api/config` reports the instance version, build, serving URLs, wallet settings and credential count. It identifies the [storage backend](../wallet.md#storage-backends) and whether generated keys use a [seed](../wallet.md#seeded-keys).

The response includes `port`, `build_id`, `version`, `storage`, `seeded_keys`, `attestation_client_id`, `base_url`, `issuer_url`, `status_list_url`, `preferred_format`, `key_attestation_level`, `tls_verify`, `tls_verify_override`, `validation_mode`, `vci_version`, `auto_accept`, `session_transcript`, `vci_client_id`, `require_haip`, `require_arf`, `require_encrypted_request`, `force_client_attestation`, `key_attestation_proof_key`, `transaction_data`, `transaction_data_types`, `delegate_sd_jwt`, `openid_federation`, `adhoc_display_images`, `tls_listener`, `imprint`, `credential_count`, `form_defaults`, `protected_relying_parties`, `news_id` and `no_builtins`.

`form_defaults` holds the limits and defaults of the UI forms. `protected_relying_parties` lists the registrations that visitors can't change. On the public demo these are the demo issuer, the demo verifier and the parties from `--relying-parties`. Otherwise the list is empty. `news_id` identifies the current news of the public demo (empty without `--news-file`). `no_builtins` is true with `--no-builtins`.

Every instance reports `consent_api` to show whether API and CLI clients can answer consent requests. Local instances also report `pid`, `wallet_dir` and `templates_dir`. The public demo hides those fields and adds a `demo` object, which retains its `consent_api` field for compatibility. `POST /api/shutdown` sends its response before stopping the instance. Requests in flight finish first, like on Ctrl-C.

`PUT /api/config/conformance` changes the settings given in its body. It takes the setting names reported by `GET /api/config`: `validation_mode`, `require_haip`, `require_arf`, `require_encrypted_request`, `vci_version`, `key_attestation_level`, `force_client_attestation`, `key_attestation_proof_key`, `transaction_data`, `transaction_data_types`, `delegate_sd_jwt`, `openid_federation`, `tls_verify_override` and `vci_client_id`. It refuses any other name. `openid_federation` switches the [experimental signature diagnostic](serve.md#openid-federation); the trust file is configured at startup and cannot be changed through this endpoint. With an empty `vci_client_id`, flows with client attestation use the client ID derived from the wallet provider key. It accepts these values for `tls_verify_override`:

| Value | HTTPS certificate verification |
|---|---|
| `true` | Verify certificates for every destination |
| `false` | Skip verification |
| `null` | Follow the mode default: strict verifies, debug skips |
| Omitted | Keep the current setting |

`GET /api/config` and the conformance response return the effective `tls_verify` value. They also return `tls_verify_override` (`null` when verification follows the mode default).

`DELETE /api/config/conformance` restores startup settings. Demo wallets reject changes. Add CA certificates at startup with `--tls-ca`.
