// Copyright 2026 Dominik Schlosser
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package wallet

import (
	"context"
	"errors"
	"fmt"
	"log"
	"slices"
	"strings"
	"time"

	"github.com/eudi-dev/eudi-dev/v3/internal/consent"
	"github.com/eudi-dev/eudi-dev/v3/internal/delegatepayload"
	"github.com/eudi-dev/eudi-dev/v3/internal/findings"
	"github.com/eudi-dev/eudi-dev/v3/internal/oid4vp"
)

// presentationEntry describes the entry point a request came through.
type presentationEntry struct {
	// action labels the activity log entries, such as presentation or issuance.
	action string
	// subject identifies the request in a findings summary.
	subject string
	// owner is the browser session that sees notifications and consent.
	owner string
	// interactive is set when a person decides. The dialog then also lists
	// credentials that do not match.
	interactive bool
}

// presentationOutcome is what the shared presentation flow decided for a
// request (ADR-0012). The entry point delivers it.
type presentationOutcome struct {
	// invalid is set for an invalid request from a relying party without a
	// trusted access certificate. The wallet reports it only to its caller and
	// sends nothing to the request's destination (RFC 6749 §4.1.2.1, applied
	// by OpenID4VP 1.0 §8.5).
	invalid     error
	invalidCode string
	// refusal is the Authorization Error Response for the verifier.
	refusal *presentationRefusal
	matches []consent.Match
	options *consent.CredentialOptions
	// nextError is the one-shot error override. The consent dialog offers it.
	nextError        *consent.NextErrorOverride
	restoreNextError func()
}

// presentationRefusal is an error the wallet sends to the verifier. status
// identifies it in an API answer: refused, error or no_match.
type presentationRefusal struct {
	status, code, description string
}

// requestRefused is the error title when the wallet refuses a request because
// of its findings. Every view uses the same title.
const requestRefused = "The wallet refused the request"

var errFederationDiagnosticOnly = errors.New("OpenID Federation presentation is unavailable in this diagnostic feature")

// A consent started with the feature off can outlive a settings change.
func (w *Wallet) federationDeliveryBlocked(req *oid4vp.Request) bool {
	return oid4vp.IsFederationClientID(req.ClientID) && w.Conformance().OpenIDFederation
}

// evaluatePresentationRequest validates a parsed request, records what it
// found and decides between refusing it and presenting credentials.
func (w *Wallet) evaluatePresentationRequest(authReq *oid4vp.Request, entry presentationEntry) presentationOutcome {
	w.PrepareARFChecks(authReq)
	checks := w.Conformance().checks()
	checks.FederationVerifier = w.FederationVerifier
	list, err := oid4vp.ValidateAuthorizationRequest(checks, authReq)
	// All findings about the request share one entry, so the activity log
	// shows one row for the protocol findings and one for the registration
	// findings. A refused request has its findings in the refusal entry.
	requestFindings := slices.Concat(list, authReq.Warnings, oid4vp.UndefinedRequestParameterFindings(authReq))
	w.warnFindings(entry.action, "authorization_request_finding", subjectRequest, specCitedSummary(entry.subject, requestFindings), requestFindings, nil)
	if checks.OpenIDFederation && oid4vp.IsFederationClientID(authReq.ClientID) {
		if authReq.FederationSignatureVerified {
			w.addProtocolLog(entry.action, "federation_signature_verified", "Request Object signature verified using a direct OpenID Federation trust chain", true, nil)
		}
		if err == nil {
			err = errFederationDiagnosticOnly
		} else {
			err = fmt.Errorf("%w: %w", errFederationDiagnosticOnly, err)
		}
		w.reportRefusal(entry.action, "authorization_request_refused", entry.owner, requestRefused, subjectRequest, specCitedSummary(entry.subject, findings.Of(err)), err)
		return presentationOutcome{invalid: err, invalidCode: oid4vp.ErrorInvalidRequest}
	}
	var authenticated *oid4vp.AuthenticatedRefusal
	// The verifier gets the error only if the wallet can encrypt it for an
	// encrypted response mode. Otherwise only the caller gets the refusal.
	if errors.As(err, &authenticated) && w.responseEncryptionError(authReq) == nil {
		event, summary := "authorization_request_refused", specCitedSummary(entry.subject, authenticated.Findings)
		if authenticated.Code == oid4vp.ErrorAccessDenied {
			event, summary = "arf_refusal", "The request does not meet the ARF rules"
		}
		w.reportRefusal(entry.action, event, entry.owner, requestRefused, subjectRequest, summary, err)
		// The description lists the findings, so the verifier under test sees
		// which rule its request breaks.
		return presentationOutcome{refusal: &presentationRefusal{
			status: "refused", code: authenticated.Code,
			description: (&findings.Error{Summary: summary, Findings: authenticated.Findings}).Error(),
		}}
	}
	if err != nil {
		w.reportRefusal(entry.action, "authorization_request_refused", entry.owner, requestRefused, subjectRequest, specCitedSummary(entry.subject, findings.Of(err)), err)
		return presentationOutcome{invalid: err, invalidCode: oid4vp.RefusalCode(w.Conformance().checks(), authReq)}
	}
	// OID4VP 1.0 §8.3.1 lets the wallet send an unencrypted error response
	// here ("MAY"). The wallet answers only its caller, with invalid_request.
	if err := w.responseEncryptionError(authReq); err != nil {
		w.reportRefusal(entry.action, "response_encryption_unavailable", entry.owner, "The response cannot be encrypted", subjectRequest, "", err)
		return presentationOutcome{invalid: err, invalidCode: oid4vp.ErrorInvalidRequest}
	}
	// The override answers only a valid request. With a person deciding, the
	// consent dialog offers it instead.
	if !entry.interactive {
		if override, _ := w.Consents().ConsumeNextError(entry.owner); override != nil {
			w.AddLog(entry.action, fmt.Sprintf("Returned error override: %s", override.Error), false)
			return presentationOutcome{refusal: &presentationRefusal{status: "error", code: override.Error, description: override.ErrorDescription}}
		}
	}

	authReq.Findings = list

	if !oid4vp.ResponseTypeRequiresVP(authReq.ResponseType) {
		return w.withNextError(presentationOutcome{}, entry)
	}
	// OID4VP 1.0 §5.5 leaves the scope values to the Wallet, and this wallet
	// defines none. §8.5 answers an unknown one with invalid_scope.
	if authReq.DCQLQuery == nil && strings.TrimSpace(authReq.Scope) != "" {
		description := fmt.Sprintf("the wallet supports no scope %q", authReq.Scope)
		w.reportRefusal(entry.action, "unsupported_scope", entry.owner, "Unsupported scope", subjectRequest, "", errors.New(description))
		return presentationOutcome{refusal: &presentationRefusal{status: "refused", code: oid4vp.ErrorInvalidScope, description: description}}
	}
	var outcome presentationOutcome
	if authReq.DCQLQuery != nil {
		outcome.matches, outcome.options = w.matchDCQL(authReq.DCQLQuery)
		if outcome.options == nil && entry.interactive && offersIssuance(authReq) {
			outcome.options = w.obtainableOptions(authReq.DCQLQuery)
		}
	}
	// A person can answer in the dialog. It also lists credentials that do not
	// match.
	if len(outcome.matches) == 0 && (outcome.options == nil || !entry.interactive) {
		w.reportRefusal(entry.action, "no_matching_credentials", entry.owner, "No matching credentials", subjectRequest, "",
			fmt.Errorf("no credential matches the query of %s", authReq.ClientID))
		// §8.5 access_denied: "The Wallet did not have the requested
		// Credentials to satisfy the Authorization Request."
		code, description := unsatisfiableQueryError(authReq.DCQLQuery)
		return presentationOutcome{refusal: &presentationRefusal{status: "no_match", code: code, description: description}}
	}
	return w.withNextError(outcome, entry)
}

// withNextError hands the one-shot error override to the consent dialog of
// an interactive request. A request that ends without a dialog leaves the
// override for the next dialog.
func (w *Wallet) withNextError(outcome presentationOutcome, entry presentationEntry) presentationOutcome {
	if entry.interactive {
		outcome.nextError, outcome.restoreNextError = w.Consents().ConsumeNextError(entry.owner)
	}
	return outcome
}

// deniedPresentation is the error response for a denial without a chosen
// error (OpenID4VP 1.0 §8.5).
var deniedPresentation = consent.NextErrorOverride{Error: oid4vp.ErrorAccessDenied, ErrorDescription: "User denied presentation"}

// askPresentationConsent shows the consent dialog and waits for the
// decision. denial is the error response for a denied presentation and nil
// for an approved one. answered is false after the timeout or when ctx ends.
// The caller reports the submission on the request's SubmissionCh. An error
// means the dialog was not shown, because too many requests wait for consent.
func (w *Wallet) askPresentationConsent(ctx context.Context, typ, owner, asking string, authReq *oid4vp.Request, outcome presentationOutcome, timeout time.Duration, shown func(*consent.Request)) (consentReq *consent.Request, matches []consent.Match, denial *consent.NextErrorOverride, answered bool, err error) {
	w.flagRevokedCertificates(outcome.matches, outcome.options)
	entries := w.transactionData(authReq)
	if len(entries) > 0 {
		w.flagTransactionData(outcome.matches, outcome.options)
	}
	if offersIssuance(authReq) {
		w.flagObtainableCredentials(authReq.DCQLQuery, outcome.options)
	}
	consentReq = newPresentationConsent(typ, owner, asking, authReq, outcome.matches, outcome.options)
	consentReq.NextError = outcome.nextError
	for _, entry := range entries {
		shown := consent.TransactionData{Type: entry.Type, CredentialIDs: entry.CredentialIDs, Data: entry.Data}
		if w.Conformance().Delegates() && w.canDelegate(entry, consentReq.MatchedCreds) {
			shown.DelegatePayload = entry.DelegatePayload()
			shown.DelegateKeyThumbprint = delegatepayload.KeyThumbprint(shown.DelegatePayload)
			shown.DelegateLimits = delegatepayload.Limits(shown.DelegatePayload)
		}
		consentReq.TransactionData = append(consentReq.TransactionData, shown)
	}
	if err := w.Consents().Create(consentReq); err != nil {
		if outcome.restoreNextError != nil {
			outcome.restoreNextError()
		}
		return nil, nil, nil, false, err
	}
	if shown != nil {
		shown(consentReq)
	}
	result, answered := w.awaitConsent(ctx, consentReq, timeout)
	if !answered {
		return consentReq, nil, nil, false, nil
	}
	if !result.Approved {
		if result.Error != nil {
			return consentReq, nil, result.Error, true, nil
		}
		denied := deniedPresentation
		return consentReq, nil, &denied, true, nil
	}
	// The answers can change while the dialog is open, so they come from the
	// request.
	return consentReq, w.consentedMatches(consentReq, consentReq.MatchedCreds, result), nil, true, nil
}

// preparePresentation creates the vp_token and the requested id_token.
func (w *Wallet) preparePresentation(authReq *oid4vp.Request, matches []consent.Match) (*preparedPresentation, error) {
	if w.federationDeliveryBlocked(authReq) {
		return nil, errFederationDiagnosticOnly
	}
	prepared := &preparedPresentation{
		ResponseURI: authReq.ResponseDestination(),
	}

	if oid4vp.ResponseTypeContains(authReq.ResponseType, "vp_token") || authReq.ResponseType == "" {
		w.renewExpiring(matches)
		// The use count of a batch credential and the delegation records
		// change, so they are saved under the store lock.
		var err error
		w.saveChange(func() bool {
			prepared.VPResult, err = w.createVPTokenMap(matches, authReq)
			return w.takePresentationStateDirty()
		})
		if err != nil {
			return nil, fmt.Errorf("creating VP token map: %w", err)
		}
	}

	if oid4vp.ResponseTypeContains(authReq.ResponseType, "id_token") {
		// DC API presentations use the platform origin as the audience, prefixed
		// with origin: (OID4VP 1.0 §5.9.3).
		idToken, err := w.createSelfIssuedIDToken(authReq.Nonce, presentationAudience(authReq))
		if err != nil {
			return nil, fmt.Errorf("creating id_token: %w", err)
		}
		prepared.IDToken = idToken
	}

	return prepared, nil
}

// renewExpiring renews the matched credentials that are about to expire, so
// headless CLI flows without the background poller present a fresh one. The
// renewal calls the issuer, so it runs before the store lock is taken. A
// failed renewal keeps the stored credential. The verifier may still accept
// it.
func (w *Wallet) renewExpiring(matches []consent.Match) {
	manage := &Management{wallet: w, commit: func(change func() error) error {
		var err error
		w.saveChange(func() bool {
			err = change()
			return err == nil
		})
		return err
	}}
	now := time.Now()
	for _, match := range matches {
		cred, ok := w.GetCredential(match.CredentialID)
		if !ok || !cred.CanRenew() || !w.credentialNeedsRenewal(cred, now) {
			continue
		}
		if _, err := manage.RenewCredential(cred.ID); err != nil {
			log.Printf("[VP] renewing %s before presenting it failed, sending the credential as it is: %v", cred.ID, err)
			continue
		}
		log.Printf("[VP] renewed %s before presenting it", cred.ID)
	}
}

// saveChange runs change under the server's store lock and saves the wallet
// when change reports true. A wallet without a server runs change alone.
func (w *Wallet) saveChange(change func() bool) {
	if w.saveMutation != nil {
		w.saveMutation(change)
		return
	}
	change()
}

// submitPreparedPresentation sends a prepared presentation to the response
// destination and records both directions in the activity log.
func (w *Wallet) submitPreparedPresentation(authReq *oid4vp.Request, matches []consent.Match, prepared *preparedPresentation) (*oid4vp.DirectPostResult, error) {
	result, err := w.submitPresentation(prepared.VPResult, prepared.IDToken, authReq.State, prepared.ResponseURI, authReq, func(response *oid4vp.AuthorizationResponseEnvelope) {
		w.addProtocolLog("presentation", "presentation_response", fmt.Sprintf("Sending presentation response to %s", authReq.ClientID), true, presentationResponseLogDetails(authReq, w, matches, prepared), PresentationLogPayload(response))
	})
	if err != nil {
		w.addProtocolLog("presentation", "presentation_failed", fmt.Sprintf("Submission failed: %v", err), false, map[string]any{"error": err.Error()}, VerifierResponseErrorPayload(err))
		return nil, err
	}
	w.addProtocolLog("presentation", "verifier_response", fmt.Sprintf("Verifier result from %s: %s", authReq.ClientID, oid4vp.FormatDirectPostResult(result)), result.StatusCode < 400, verifierResponseLogDetails(authReq, prepared, result))
	return result, nil
}

// deliverAuthorizationError returns an OpenID4VP 1.0 §8.5 Authorization Error
// Response over the Response Mode of the request. §5.6: "Both successful and
// error responses SHOULD be returned using the supplied Response Mode."
func (w *Wallet) deliverAuthorizationError(authReq *oid4vp.Request, errorCode, errorDescription string) (*oid4vp.DirectPostResult, error) {
	responseURI := authReq.ResponseDestination()
	errorDetails := presentationRequestLogDetails(authReq)
	addStringDetail(errorDetails, "submission_uri", responseURI)
	errorDetails["direction"] = "outbound"
	errorDetails["error"] = errorCode
	addStringDetail(errorDetails, "error_description", errorDescription)
	if authReq.Source != "" {
		errorDetails["source"] = authReq.Source
	}
	result, err := w.submitAuthorizationError(errorCode, errorDescription, authReq.State, responseURI, authReq, func(response *oid4vp.AuthorizationResponseEnvelope) {
		w.addProtocolLog("presentation", "presentation_error_response", fmt.Sprintf("Sending authorization error to %s", authReq.ClientID), true, errorDetails, PresentationLogPayload(response))
	})
	if err != nil {
		w.addProtocolLog("presentation", "presentation_failed", fmt.Sprintf("Error submission failed: %v", err), false, map[string]any{"error": err.Error()}, VerifierResponseErrorPayload(err))
		return nil, err
	}
	w.addProtocolLog("presentation", "verifier_response", fmt.Sprintf("Verifier result from %s: %s", authReq.ClientID, oid4vp.FormatDirectPostResult(result)), result.StatusCode < 400, verifierResponseLogDetails(authReq, &preparedPresentation{ResponseURI: responseURI}, result))
	return result, nil
}

func applyClientAuth(r *consent.Request, params *oid4vp.Request) {
	r.ClientAuthSigned, r.ClientAuthDetail = oid4vp.ClientAuthState(params)
	r.ClientName = oid4vp.ClientMetadataName(params)
}
