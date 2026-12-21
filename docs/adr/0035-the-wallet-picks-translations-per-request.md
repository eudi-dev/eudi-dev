# The wallet picks translations per request

Issuers, verifiers and Type Metadata give their texts in several languages. These texts are the issuer's name and the name and description of a credential (OID4VCI 1.0 §12.2.4, SD-JWT VC §5.5). They are also the claim names of an offer, the purposes of a registration certificate (ETSI TS 119 475) and the UI labels and payload parameter names of an SCA Attestation (EUDI TS12 v1.0.1 §3.3). A user reads them in the consent dialog and on the credential cards.

## Decision

The wallet keeps every translation and picks one when it answers a request. The browser's `Accept-Language` header (RFC 9110 §12.5.4) decides. `internal/locale` matches the header against the language tags with `golang.org/x/text/language`. A region falls back to its language, so `de-AT` finds `de`. A match with less than high confidence counts as no match, so `zh-TW` does not show `zh-CN`. Without a match, and for clients without the header such as curl and the CLI, the wallet shows English, else the first translation.

The answers that depend on the header send `Vary: Accept-Language`.

The wallet's own pages stay in English. Only texts from issuers, verifiers and Type Metadata follow the browser.

A credential card keeps the images and colors of the default display entry. Only its name and description change with the language. An issuer that gives each language its own logo shows the English logo.

## Consequences

A request created by a scheme handler or the API has no browser yet. Its texts are picked when a browser reads it, so the same request reads in German in one browser and in English in another.

A stored credential carries `translations` in its display and `issuer_names` next to `issuer_name`. Credentials stored before keep the one language they were saved with.

The default changed from the first display entry to the English one. An API client that relied on the first entry now gets the English entry when there is one.
