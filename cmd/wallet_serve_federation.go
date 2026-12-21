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

package cmd

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/idfoundry/fapigo/federation"

	"github.com/eudi-dev/eudi-dev/v3/internal/oid4vp"
	"github.com/eudi-dev/eudi-dev/v3/internal/wallet"
)

const maxFederationConfigBytes = 1 << 20

type serveFederationFile struct {
	TrustAnchors []struct {
		EntityID string          `json:"entity_id"`
		JWKS     json.RawMessage `json:"jwks"`
	} `json:"trust_anchors"`
	AllowedOrigins     []string        `json:"allowed_origins"`
	TLSCAFile          json.RawMessage `json:"tls_ca_file"`
	AllowLoopbackHTTPS json.RawMessage `json:"allow_loopback_https"`
}

func configureServeFederation(w *wallet.Wallet, path string, demo bool) error {
	if strings.TrimSpace(path) == "" {
		return fmt.Errorf("a Federation JSON file is required")
	}
	data, err := readFederationFile(path)
	if err != nil {
		return fmt.Errorf("reading Federation JSON: %w", err)
	}
	var file serveFederationFile
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&file); err != nil {
		return fmt.Errorf("invalid Federation JSON: expected an object with known configuration members")
	}
	if err := decoder.Decode(new(json.RawMessage)); err != io.EOF {
		return fmt.Errorf("unexpected data after Federation JSON object")
	}
	config := oid4vp.FederationConfig{AllowedOrigins: file.AllowedOrigins}
	if file.AllowLoopbackHTTPS != nil {
		var allow *bool
		if err := json.Unmarshal(file.AllowLoopbackHTTPS, &allow); err != nil || allow == nil {
			return fmt.Errorf("allow_loopback_https must be a boolean")
		}
		if demo && *allow {
			return fmt.Errorf("Federation loopback HTTPS is unavailable in the public demo")
		}
		config.AllowLoopbackHTTPS = *allow
	}
	for _, entry := range file.TrustAnchors {
		config.TrustAnchors = append(config.TrustAnchors, federation.TrustAnchor{EntityID: entry.EntityID, JWKS: entry.JWKS})
	}
	if file.TLSCAFile != nil {
		var caPath string
		if err := json.Unmarshal(file.TLSCAFile, &caPath); err != nil || strings.TrimSpace(caPath) == "" {
			return fmt.Errorf("tls_ca_file must name a PEM file")
		}
		if !filepath.IsAbs(caPath) {
			caPath = filepath.Join(filepath.Dir(path), caPath)
		}
		config.TLSCAPEM, err = readFederationFile(caPath)
		if err != nil {
			return fmt.Errorf("reading Federation TLS CA file: %w", err)
		}
	}
	verifier, err := oid4vp.NewFederationVerifier(config)
	if err != nil {
		return err
	}
	w.FederationVerifier = verifier
	return nil
}

func readFederationFile(path string) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxFederationConfigBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxFederationConfigBytes {
		return nil, fmt.Errorf("Federation config files are limited to %d bytes", maxFederationConfigBytes)
	}
	return data, nil
}
