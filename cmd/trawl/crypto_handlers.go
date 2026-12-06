package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
)

func (s *server) handleGetCapabilities(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.core.Capabilities())
}

func (s *server) handleGetCryptoAuditReport(w http.ResponseWriter, r *http.Request) {
	policyID := r.URL.Query().Get("policy")
	rep, err := s.core.CryptoAuditReport(r.Context(), policyID)
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

func (s *server) handleGetCryptoObservations(w http.ResponseWriter, r *http.Request) {
	assetID := r.URL.Query().Get("assetId")
	obs, err := s.core.CryptoObservations(r.Context(), assetID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, obs)
}

func (s *server) handleGetCryptoPolicyPacks(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.core.CryptoPolicyPacks())
}

func (s *server) handleSetCryptoPolicyPack(w http.ResponseWriter, r *http.Request) {
	var body struct {
		PolicyID string `json:"policyId"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, fmt.Errorf("invalid JSON payload"))
		return
	}
	pack, err := s.core.SetCryptoPolicyPack(r.Context(), body.PolicyID)
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, pack)
}

func (s *server) handleImportCryptoCBOM(w http.ResponseWriter, r *http.Request) {
	var body struct {
		SourceName string          `json:"sourceName"`
		RepoURL    string          `json:"repoUrl"`
		CBOM       json.RawMessage `json:"cbom"`
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxBodyBytes))
	if err != nil {
		writeError(w, http.StatusBadRequest, fmt.Errorf("failed to read CBOM body"))
		return
	}
	// Accept either a wrapped envelope {sourceName, repoUrl, cbom} or a raw CycloneDX CBOM JSON document.
	cbomBytes := raw
	sourceName := r.URL.Query().Get("sourceName")
	repoURL := r.URL.Query().Get("repoUrl")
	if err := json.Unmarshal(raw, &body); err == nil && len(body.CBOM) > 0 {
		cbomBytes = body.CBOM
		if body.SourceName != "" {
			sourceName = body.SourceName
		}
		if body.RepoURL != "" {
			repoURL = body.RepoURL
		}
	}

	imp, err := s.core.ImportCryptoCBOM(r.Context(), sourceName, repoURL, cbomBytes)
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, imp)
}

func (s *server) handleScanPublicRepoCrypto(w http.ResponseWriter, r *http.Request) {
	var body struct {
		RepoURL  string `json:"repoUrl"`
		PolicyID string `json:"policyId"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, fmt.Errorf("invalid JSON payload"))
		return
	}
	res, err := s.core.ScanPublicRepoCrypto(r.Context(), body.RepoURL, body.PolicyID)
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}
