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
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/eudi-dev/eudi-dev/v3/internal/consent"
	"github.com/eudi-dev/eudi-dev/v3/internal/findings"
	"github.com/eudi-dev/eudi-dev/v3/internal/jsonutil"
	"github.com/eudi-dev/eudi-dev/v3/internal/oid4vc"
	"github.com/eudi-dev/eudi-dev/v3/internal/oid4vp"
)

// Interactive Authorization (OpenID4VCI 1.1 §6) replaces the browser redirect
// of the authorization code grant with a conversation at the Authorization
// Challenge Endpoint.
const (
	// interactionTypePresentation is the OpenID4VP presentation interaction of
	// §6.2.1.1.
	interactionTypePresentation = "urn:openid:dcp:ia:openid4vp_presentation"

	// interactionTypeAuthViaWeb is the browser interaction of §6.2.1.2. The
	// wallet sends the user's browser to the authorization endpoint with the
	// server's request_uri (RFC 9126 §4). The redirect back carries the code or
	// an auth_session.
	interactionTypeAuthViaWeb = "urn:openid:dcp:ia:auth_via_web"

	// errorInsufficientAuthorization is the error of an Interaction Required
	// Response (§6.2.1). It comes in the error member. The draft's prose says
	// error_code once. Its examples, first-party-apps §5.2.2 and RFC 6749 §5.2
	// all use error.
	errorInsufficientAuthorization = "insufficient_authorization"

	// errorRedirectToWeb means the authorization server wants the exchange
	// finished in a browser (first-party-apps §5.2.2.1.1).
	errorRedirectToWeb = "redirect_to_web"
)

// redirectToWebError carries a redirect_to_web response back to the caller.
// The caller runs the browser redirect flow. requestURI is the server's pushed
// request. It is empty when the server offered none. The wallet then starts
// its own authorization request.
type redirectToWebError struct {
	requestURI string
}

func (e *redirectToWebError) Error() string {
	return "the authorization server asked for the authorization to continue in a browser (redirect_to_web)"
}

func isRedirectToWeb(err error) bool {
	var target *redirectToWebError
	return errors.As(err, &target)
}

func redirectToWebRequestURI(err error) string {
	var target *redirectToWebError
	if errors.As(err, &target) {
		return target.requestURI
	}
	return ""
}

// The browser fallback needs a callback URI. Interactive authorization itself
// does not.
func (w *Wallet) noteRedirectToWeb(endpoint, redirectURI, authorizationEndpoint string) error {
	if redirectURI == "" {
		return fmt.Errorf("the authorization server asked for a browser sign-in (redirect_to_web), which needs a redirect URI: run the wallet with --vci-redirect-uri")
	}
	if authorizationEndpoint == "" {
		return fmt.Errorf("the authorization server asked for a browser sign-in (redirect_to_web) but published no authorization_endpoint")
	}
	w.addProtocolLog("issuance", "interactive_authorization_redirect_to_web",
		"Authorization server sent the sign-in to a browser", true, map[string]any{
			"authorization_challenge_endpoint": endpoint,
			"authorization_endpoint":           authorizationEndpoint,
		})
	return nil
}

// Limit interaction rounds so an issuer cannot keep the wallet in an endless
// conversation.
const maxInteractiveAuthorizationRounds = 8

const interactiveAuthorizationConsentTimeout = 5 * time.Minute

func interactiveAuthorizationEndpoint(oauthMeta map[string]any) string {
	endpoint, _ := oauthMeta["authorization_challenge_endpoint"].(string)
	return strings.TrimSpace(endpoint)
}

// interactionTypesSupported lists the interaction types for the initial
// request (§6.1.1). §6.2.1 makes a wallet abort on an unsupported type, so the
// list holds only supported types. The browser interaction needs a redirect
// URI and an authorization endpoint.
func (w *Wallet) interactionTypesSupported(setup authorizationCodeSetup) []string {
	types := []string{interactionTypePresentation}
	// §6.2.1.2: "the redirect URI MUST be an https URL as per Section 7.2 of
	// [RFC8252]".
	if strings.HasPrefix(setup.redirectURI, "https://") && setup.authorizationEndpoint != "" {
		types = append(types, interactionTypeAuthViaWeb)
	}
	return types
}

// obtainInteractiveAuthorizationCode runs the Authorization Challenge
// conversation of §6.1 and §6.2 and returns the authorization code. viaWeb is
// true when the code came through the auth_via_web browser redirect. The token
// request then has to repeat the redirect URI (RFC 6749 §4.1.3).
func (w *Wallet) obtainInteractiveAuthorizationCode(endpoint string, setup authorizationCodeSetup, offer *oid4vc.CredentialOffer) (code string, viaWeb bool, err error) {
	form := w.initialAuthorizationChallengeForm(setup, offer)

	var authSession string
	var vpToken map[string][]string
	for round := 1; round <= maxInteractiveAuthorizationRounds; round++ {
		response, err := w.postAuthorizationChallenge(endpoint, form, vpToken, setup)
		if err != nil {
			return "", false, err
		}

		code, err := w.authorizationChallengeCode(response)
		if err != nil {
			return "", false, err
		}
		if code != "" {
			return code, false, nil
		}

		errorCode := jsonutil.GetString(response, "error")
		if errorCode == errorRedirectToWeb {
			return "", false, &redirectToWebError{requestURI: jsonutil.GetString(response, "request_uri")}
		}
		if errorCode != errorInsufficientAuthorization {
			return "", false, authorizationChallengeError(response)
		}
		// §6.2.1: "The Wallet MUST ignore the auth_session key when processing
		// Interaction Required Responses for interaction types that do not
		// specify a requirement to include the auth_session key." Only the
		// presentation interaction requires it (§6.2.1.1).
		if jsonutil.GetString(response, "interaction_type_required") == interactionTypePresentation {
			authSession = jsonutil.GetString(response, "auth_session")
			if authSession == "" {
				return "", false, fmt.Errorf("authorization server asked for a presentation without an auth_session (OpenID4VCI 1.1 §6.2.1.1)")
			}
		}

		outcome, err := w.runAuthorizationInteraction(endpoint, response, setup)
		if err != nil {
			return "", false, err
		}
		// The browser interaction can finish the authorization by itself. The
		// redirect back to the wallet carries the code (§6.2.1.2).
		if outcome.code != "" {
			return outcome.code, true, nil
		}
		next := outcome.form
		if next == nil {
			next = url.Values{}
		}
		if outcome.authSession != "" {
			authSession = outcome.authSession
			// §6.2.1.2: the Authorization Server "MUST enforce the correct
			// usage of the code_verifier in the intermediate request that
			// follows the completion of the urn:openid:dcp:ia:auth_via_web
			// interaction". The initial request carried the code_challenge.
			next.Set("code_verifier", setup.codeVerifier)
		}
		next.Set("auth_session", authSession)
		if setup.clientID != "" {
			next.Set("client_id", setup.clientID)
		}
		form = next
		vpToken = outcome.vpToken
	}

	return "", false, fmt.Errorf("interactive authorization did not finish after %d rounds", maxInteractiveAuthorizationRounds)
}

// An interaction returns the form for the next challenge. A browser callback
// returns a code or a new auth_session instead.
type interactionOutcome struct {
	form        url.Values
	code        string
	authSession string
	// vpToken is the presentation inside the form, for the activity log. An
	// encrypted openid4vp_response hides it.
	vpToken map[string][]string
}

func (w *Wallet) initialAuthorizationChallengeForm(setup authorizationCodeSetup, offer *oid4vc.CredentialOffer) url.Values {
	form := url.Values{}
	form.Set("response_type", "code")
	form.Set("client_id", setup.clientID)
	setValues(form, setup.credentialRequest)
	// A redirect_to_web response needs state to build a browser request whose
	// callback matches this flow.
	form.Set("state", setup.state)
	form.Set("code_challenge", setup.codeChallenge)
	form.Set("code_challenge_method", "S256")
	form.Set("interaction_types_supported", strings.Join(w.interactionTypesSupported(setup), ","))
	if setup.redirectURI != "" {
		form.Set("redirect_uri", setup.redirectURI)
	}
	if offer != nil && offer.Grants.IssuerState != "" {
		form.Set("issuer_state", offer.Grants.IssuerState)
	}
	return form
}

// postAuthorizationChallenge sends one request to the Authorization Challenge
// Endpoint and returns its JSON response. The body decides the outcome. An
// Interaction Required Response (§6.2.1) is a 403 with a request for the
// wallet in its body.
func (w *Wallet) postAuthorizationChallenge(endpoint string, form url.Values, vpToken map[string][]string, setup authorizationCodeSetup) (map[string]any, error) {
	requestDetails := formRequestLogDetails(endpoint, "authorization_challenge", form)
	if len(vpToken) > 0 {
		requestDetails["vp_token"] = vpToken
	}
	body := []byte(form.Encode())
	var sent http.Header
	respBody, status, reqErr := doDPoPRequest("POST", endpoint, "application/x-www-form-urlencoded", "", body,
		"", "", setup.dpopKey, &setup.nonces.authzServer, w.clientAuthenticatorFor(setup.clientAuth, setup.clientID, setup.clientKey), w.HTTPClient(), &sent)
	addRequestHeaders(requestDetails, sent)
	w.addProtocolLog("issuance", "authorization_challenge_request",
		fmt.Sprintf("Authorization challenge request to %s", endpoint), true,
		requestDetails, formLogPayload("Request", form))

	var response map[string]any
	if len(respBody) > 0 {
		if err := json.Unmarshal(respBody, &response); err != nil {
			response = nil
		}
	}
	if response == nil {
		err := reqErr
		if err == nil {
			err = fmt.Errorf("authorization challenge response was not JSON")
		}
		w.addProtocolLog("issuance", "authorization_challenge_response",
			fmt.Sprintf("Authorization challenge response from %s", endpoint), false,
			responseMapLogDetails(endpoint, "authorization_challenge", nil, err), &LogPayload{Label: "Response", Body: string(respBody)})
		return nil, fmt.Errorf("authorization challenge request: %w", err)
	}

	details := responseMapLogDetails(endpoint, "authorization_challenge", response, nil)
	details["status_code"] = status
	// An Interaction Required Response carries an error member and a 403. It
	// is recorded as a successful step.
	errorCode := jsonutil.GetString(response, "error")
	w.addProtocolLog("issuance", "authorization_challenge_response",
		fmt.Sprintf("Authorization challenge response from %s", endpoint),
		errorCode == "" || errorCode == errorInsufficientAuthorization, details, &LogPayload{Label: "Response", Body: string(respBody)})
	return response, nil
}

// authorizationChallengeCode reads the Authorization Code Response of
// first-party-apps §5.2.1. The code is in authorization_code.
func (w *Wallet) authorizationChallengeCode(response map[string]any) (string, error) {
	if code := jsonutil.GetString(response, "authorization_code"); code != "" {
		return code, nil
	}
	// Some servers send code. It is accepted as an alias for authorization_code
	// with a warning.
	if code := jsonutil.GetString(response, "code"); code != "" {
		if err := w.reportServerDeviation(findings.FirstPartyApps.Protocol("§5.2.1").New("the authorization challenge response carries the authorization code in \"code\" instead of \"authorization_code\"")); err != nil {
			return "", err
		}
		return code, nil
	}
	return "", nil
}

func authorizationChallengeError(response map[string]any) error {
	code := jsonutil.GetString(response, "error")
	if code == "" {
		return fmt.Errorf("authorization challenge response carried neither an authorization code nor an error")
	}
	if description := jsonutil.GetString(response, "error_description"); description != "" {
		return fmt.Errorf("authorization challenge failed: %s: %s", code, description)
	}
	return fmt.Errorf("authorization challenge failed: %s", code)
}

func (w *Wallet) runAuthorizationInteraction(endpoint string, response map[string]any, setup authorizationCodeSetup) (*interactionOutcome, error) {
	interaction := jsonutil.GetString(response, "interaction_type_required")
	switch interaction {
	case interactionTypePresentation:
		return w.runPresentationInteraction(endpoint, response, setup)
	case interactionTypeAuthViaWeb:
		if setup.redirectURI == "" || setup.authorizationEndpoint == "" {
			return nil, fmt.Errorf("authorization server asked for the %s interaction, which this wallet did not advertise (it needs a redirect URI and an authorization endpoint)", interactionTypeAuthViaWeb)
		}
		return w.runAuthViaWebInteraction(response, setup)
	case "":
		return nil, fmt.Errorf("authorization server asked for an interaction without an interaction type (OpenID4VCI 1.1 §6.2.1 makes interaction_type_required REQUIRED)")
	default:
		// §6.2.1: "If a Wallet receives an interaction_type_required value
		// that it does not support, it MUST abort the issuance process."
		return nil, fmt.Errorf("authorization server asked for the unsupported interaction type %q", interaction)
	}
}

// runAuthViaWebInteraction performs the browser interaction of §6.2.1.2. The
// server's response carries a request_uri, and "the Wallet MUST use ... to
// build an Authorization Request as defined in Section 4 of RFC9126". The
// wallet opens that URL in the user's browser and waits for the redirect. The
// redirect carries the authorization code when the authorization is complete.
// It carries an auth_session when more steps remain at the challenge endpoint.
func (w *Wallet) runAuthViaWebInteraction(response map[string]any, setup authorizationCodeSetup) (*interactionOutcome, error) {
	requestURI := strings.TrimSpace(jsonutil.GetString(response, "request_uri"))
	if requestURI == "" {
		return nil, fmt.Errorf("authorization server asked for the %s interaction without a request_uri (OpenID4VCI 1.1 §6.2.1.2)", interactionTypeAuthViaWeb)
	}

	w.addProtocolLog("issuance", "interactive_authorization_auth_via_web",
		"Authorization server asked for a browser sign-in (auth_via_web)", true, map[string]any{
			"authorization_endpoint": setup.authorizationEndpoint,
			"request_uri":            requestURI,
		})

	values, err := runAuthorizationCodeRequest(w, setup.authorizationEndpoint, setup.clientID, requestURI, nil, setup.redirectURI, setup.state, setup.issuer, consent.AuthorizationPrompt{Owner: setup.owner, Flow: setup.flow, Tab: setup.tab, CallerNavigates: setup.callerNavigates, Cancelled: setup.cancelled}, setup.issRequired)
	if err != nil {
		return nil, err
	}
	if errorCode := values.Get("error"); errorCode != "" {
		if description := values.Get("error_description"); description != "" {
			return nil, fmt.Errorf("the browser sign-in failed: %s: %s", errorCode, description)
		}
		return nil, fmt.Errorf("the browser sign-in failed: %s", errorCode)
	}
	if code := values.Get("code"); code != "" {
		return &interactionOutcome{code: code}, nil
	}
	if session := values.Get("auth_session"); session != "" {
		return &interactionOutcome{form: url.Values{}, authSession: session}, nil
	}
	return nil, fmt.Errorf("the redirect back from the browser sign-in carried neither a code nor an auth_session (OpenID4VCI 1.1 §6.2.1.2)")
}

// runPresentationInteraction answers a Require Presentation response
// (§6.2.1.1). The authorization server acts as the Verifier.
func (w *Wallet) runPresentationInteraction(endpoint string, response map[string]any, setup authorizationCodeSetup) (*interactionOutcome, error) {
	request, ok := response["openid4vp_request"].(map[string]any)
	if !ok || len(request) == 0 {
		return nil, fmt.Errorf("authorization server asked for a presentation without an openid4vp_request (OpenID4VCI 1.1 §6.2.1.1)")
	}

	authReq, err := w.parseInteractiveAuthorizationRequest(request, endpoint)
	if err != nil {
		return nil, err
	}
	authReq.Session = setup.owner
	w.addPresentationRequestLogEntry(authReq)

	outcome := w.evaluatePresentationRequest(authReq, presentationEntry{
		action: "issuance", subject: "The issuer's openid4vp_request", owner: setup.owner,
		interactive: !w.AutoAcceptSetting() && !setup.presentationConsented,
	})
	switch {
	case outcome.invalid != nil:
		return nil, fmt.Errorf("openid4vp_request: %w", outcome.invalid)
	case outcome.refusal != nil:
		// §6.2.1.1: openid4vp_response "in the case of an error instead
		// encodes the Authorization Error Response parameters".
		return interactionErrorOutcome(w.interactionErrorResponse(authReq, outcome.refusal.code, outcome.refusal.description))
	}

	matches, denial, err := w.awaitInteractivePresentationConsent(setup.cancelled, endpoint, authReq, outcome, setup.presentationConsented, setup.owner)
	if err != nil {
		return nil, err
	}
	if denial != nil {
		w.AddLog("issuance", "Denied the presentation the issuer asked for with "+denial.Error, false)
		return interactionErrorOutcome(w.interactionErrorResponse(authReq, denial.Error, denial.ErrorDescription))
	}

	prepared, err := w.preparePresentation(authReq, matches)
	if refusal, ok := asTransactionDataRefusal(err); ok {
		return interactionErrorOutcome(w.interactionErrorResponse(authReq, oid4vp.ErrorInvalidTransactionData, refusal.Error()))
	}
	if err != nil {
		return nil, fmt.Errorf("creating the presentation for interactive authorization: %w", err)
	}
	vpResult := prepared.VPResult
	// In Interactive Authorization the auth_session correlates the exchange.
	envelope, err := w.buildAuthorizationResponse(vpResult, prepared.IDToken, authReq.State, authReq)
	if err != nil {
		return nil, fmt.Errorf("building the presentation response for interactive authorization: %w", err)
	}

	encoded, err := encodeInteractiveAuthorizationResponse(envelope)
	if err != nil {
		return nil, err
	}

	payload := PresentationLogPayload(envelope)
	if payload.Encrypted {
		payload.Wire = encoded
	}
	w.AddLogPayload("issuance", fmt.Sprintf("Presented %d credential(s) to satisfy interactive authorization", len(matches)), true, map[string]any{
		"event":                            "interactive_authorization_presentation",
		"authorization_challenge_endpoint": endpoint,
		"response_mode":                    authReq.ResponseMode,
		"query_ids":                        vpResult.QueryIDs(),
	}, payload)

	form := url.Values{}
	form.Set("openid4vp_response", encoded)
	return &interactionOutcome{form: form, vpToken: vpResult.VPToken()}, nil
}

func interactionErrorOutcome(form url.Values, err error) (*interactionOutcome, error) {
	if err != nil {
		return nil, err
	}
	return &interactionOutcome{form: form}, nil
}

func (w *Wallet) interactionErrorResponse(params *oid4vp.Request, errorCode, description string) (url.Values, error) {
	envelope, err := w.buildAuthorizationErrorResponse(errorCode, description, params.State, params)
	if err != nil {
		return nil, fmt.Errorf("building the error response for interactive authorization: %w", err)
	}
	encoded, err := encodeInteractiveAuthorizationResponse(envelope)
	if err != nil {
		return nil, err
	}
	form := url.Values{}
	form.Set("openid4vp_response", encoded)
	return form, nil
}

// encodeInteractiveAuthorizationResponse renders an authorization response as
// the openid4vp_response parameter of §6.2.1.1. That is a JSON object of the
// response parameters, or the JWE under response when encrypted.
func encodeInteractiveAuthorizationResponse(envelope *oid4vp.AuthorizationResponseEnvelope) (string, error) {
	if envelope == nil {
		return "", fmt.Errorf("no authorization response to send")
	}
	payload := envelope.Plain
	if envelope.ResponseJWT != "" {
		payload = map[string]any{"response": envelope.ResponseJWT}
	}
	if len(payload) == 0 {
		return "", fmt.Errorf("authorization response for response_mode %q was empty", envelope.ResponseMode)
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("encoding openid4vp_response: %w", err)
	}
	return string(encoded), nil
}

// parseInteractiveAuthorizationRequest reads the openid4vp_request of
// §6.2.1.1. Its contents are "the same as for requests passed to the Digital
// Credentials API". That is a signed Request Object under request, or the
// parameters themselves.
func (w *Wallet) parseInteractiveAuthorizationRequest(request map[string]any, endpoint string) (*oid4vp.Request, error) {
	opts := oid4vc.ParseOptions{
		BeforeRequestURIFetch: w.rejectFederationRequestURI,
		FetchRequestURI: MakeFetchRequestURI(w, func(format string, args ...any) {
			log.Printf("[VCI] "+format, args...)
		}),
	}

	raw := jsonutil.GetString(request, "request")
	signed := raw != ""
	if !signed {
		encoded, err := json.Marshal(request)
		if err != nil {
			return nil, fmt.Errorf("encoding openid4vp_request: %w", err)
		}
		raw = string(encoded)
	}

	parsed, err := oid4vp.ParseAuthorizationRequestWithOptions(raw, opts)
	if err != nil {
		return nil, fmt.Errorf("parsing openid4vp_request: %w", err)
	}

	params := oid4vp.RequestFrom(parsed)
	params.Source = sourceInteractiveAuthorization
	params.RequestOrigin = derivedOrigin(endpoint)
	params.InteractiveAuthorizationEndpoint = endpoint

	// §6.2.1.1 answers the interaction with a presentation, so the request
	// has to ask for a vp_token.
	if params.ResponseType != "" && !oid4vp.ResponseTypeContains(params.ResponseType, "vp_token") {
		return nil, fmt.Errorf("openid4vp_request has response_type %q and asks for no vp_token. The presentation interaction of OpenID4VCI 1.1 §6.2.1.1 sends a vp_token", params.ResponseType)
	}

	// §6.2.1.1: "The response_mode MUST be either ia_post for unencrypted
	// responses or ia_post.jwt for encrypted responses."
	if !oid4vp.IsInteractiveAuthorizationResponseMode(params.ResponseMode) {
		return nil, fmt.Errorf("openid4vp_request has response_mode %q, which OpenID4VCI 1.1 §6.2.1.1 does not allow here (ia_post or ia_post.jwt)", params.ResponseMode)
	}

	return params, nil
}

// derivedOrigin is the origin of a URL per RFC 6454 §4 (scheme, host and
// port). §6.2.1.1: "the derived Origin from
// https://example.com/authorize-challenge is https://example.com".
func derivedOrigin(rawURL string) string {
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return ""
	}
	return parsed.Scheme + "://" + parsed.Host
}

// awaitInteractivePresentationConsent asks the user to approve a
// presentation required by the issuer for issuance. Consent to receive a
// credential does not cover disclosing one, so this is a separate prompt.
// denial is the error response for a denied presentation.
func (w *Wallet) awaitInteractivePresentationConsent(cancelled <-chan struct{}, endpoint string, authReq *oid4vp.Request, outcome presentationOutcome, consented bool, owner string) ([]consent.Match, *consent.NextErrorOverride, error) {
	if w.AutoAcceptSetting() || consented {
		return outcome.matches, nil, nil
	}

	// An unsigned request carries no client_id (Appendix A.2). The prompt then
	// shows the challenge endpoint, because the presentation is bound to it.
	asking := authReq.ClientID
	if asking == "" {
		asking = derivedOrigin(endpoint)
	}
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	go func() {
		select {
		case <-cancelled:
			stop()
		case <-ctx.Done():
		}
	}()
	// On a shared wallet the browser that started issuance gets this prompt.
	consentReq, matches, denial, answered, err := w.askPresentationConsent(ctx, consent.TypeIssuancePresentation, owner, asking, authReq, outcome, interactiveAuthorizationConsentTimeout, nil)
	if err != nil {
		return nil, nil, err
	}
	if !answered && ctx.Err() != nil {
		consentReq.SubmissionCh <- consent.SubmissionResult{Error: "cancelled"}
		return nil, nil, errSignInCancelled
	}
	if !answered {
		consentReq.SubmissionCh <- consent.SubmissionResult{Error: "consent timeout"}
		return nil, nil, fmt.Errorf("no answer to the presentation the issuer asked for")
	}
	consentReq.SubmissionCh <- consent.SubmissionResult{StatusCode: 200}
	return matches, denial, nil
}

func (w *Wallet) addPresentationRequestLogEntry(authReq *oid4vp.Request) {
	details := presentationRequestLogDetails(authReq)
	details["direction"] = "inbound"
	details["source"] = "interactive_authorization"
	w.addProtocolLog("issuance", "interactive_authorization_presentation_request",
		"Issuer asked for a presentation before issuing", true, details, presentationRequestLogPayload(authReq))
}
