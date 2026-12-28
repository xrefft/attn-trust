// Package mcp implements a pure-Go stdlib Model Context Protocol (MCP)
// stdio JSON-RPC 2.0 server exposing ATNP/0.1 cryptographic verification,
// conformance testing, Cold-Root delegation auditing, bilingual contradiction
// screening, dual-cap quota estimation, and live peer inspection tools.
//
// Zero external dependencies: uses only the Go standard library.
package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/xrefft/attn-trust/internal/conformance"
	"github.com/xrefft/attn-trust/internal/crypto"
	"github.com/xrefft/attn-trust/internal/model"
	"github.com/xrefft/attn-trust/internal/node"
	"github.com/xrefft/attn-trust/internal/quota"
	"github.com/xrefft/attn-trust/internal/screen"
)

const (
	// ProtocolVersion is the MCP JSON-RPC protocol version supported by this server.
	ProtocolVersion = "2024-11-05"
	// DefaultServerName is reported in MCP initialize serverInfo.
	DefaultServerName = "attn-trust"
	// DefaultServerVersion is reported in MCP initialize serverInfo.
	DefaultServerVersion = "0.1.0-mvp"
	// DefaultGenesisPath is the default location of Genesis RootProject #0.
	DefaultGenesisPath = "protocol/genesis/atnp-genesis-v0.1.json"
)

// JSON-RPC 2.0 error codes.
const (
	errCodeParseError     = -32700
	errCodeInvalidRequest = -32600
	errCodeMethodNotFound = -32601
	errCodeInvalidParams  = -32602
	errCodeInternalError  = -32603
)

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

// ToolDefinition describes one MCP tool exposed by tools/list.
type ToolDefinition struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

// ContentItem is a single content block in an MCP tools/call result.
type ContentItem struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

// ToolCallResult is the MCP tools/call response payload.
type ToolCallResult struct {
	Content []ContentItem `json:"content"`
	IsError bool          `json:"isError,omitempty"`
}

// Server is a newline-delimited stdio JSON-RPC 2.0 MCP server for ATNP/0.1.
type Server struct {
	in         io.Reader
	out        io.Writer
	name       string
	version    string
	httpClient *http.Client
	tools      []ToolDefinition
}

// NewServer creates a new MCP Server reading JSON-RPC requests from in and
// writing JSON-RPC responses to out.
func NewServer(in io.Reader, out io.Writer) *Server {
	s := &Server{
		in:         in,
		out:        out,
		name:       DefaultServerName,
		version:    DefaultServerVersion,
		httpClient: &http.Client{Timeout: 10 * time.Second},
	}
	s.tools = defaultToolDefinitions()
	return s
}

// Serve reads newline-delimited JSON-RPC 2.0 messages from s.in until EOF or
// ctx cancellation, writing each response as a single JSON line to s.out.
func (s *Server) Serve(ctx context.Context) error {
	reader := bufio.NewReaderSize(s.in, 64*1024)
	for {
		select {
		case <-ctx.Done():
			return nil
		default:
		}

		line, err := reader.ReadBytes('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return fmt.Errorf("mcp: read input: %w", err)
		}

		trimmed := bytes.TrimSpace(line)
		if len(trimmed) > 0 {
			if resp := s.handleMessage(trimmed); resp != nil {
				if werr := s.writeResponse(resp); werr != nil {
					return fmt.Errorf("mcp: write output: %w", werr)
				}
			}
		}

		if errors.Is(err, io.EOF) {
			return nil
		}
	}
}

func (s *Server) writeResponse(resp *rpcResponse) error {
	raw, err := json.Marshal(resp)
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	_, err = s.out.Write(raw)
	return err
}

func (s *Server) handleMessage(raw []byte) *rpcResponse {
	var req rpcRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      json.RawMessage("null"),
			Error: &rpcError{
				Code:    errCodeParseError,
				Message: fmt.Sprintf("invalid JSON: %v", err),
			},
		}
	}

	if req.JSONRPC != "" && req.JSONRPC != "2.0" {
		if len(req.ID) == 0 {
			return nil
		}
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error: &rpcError{
				Code:    errCodeInvalidRequest,
				Message: fmt.Sprintf("unsupported jsonrpc version %q", req.JSONRPC),
			},
		}
	}

	// Notifications have no ID and MUST NOT receive a response.
	isNotification := len(req.ID) == 0 || string(bytes.TrimSpace(req.ID)) == "null"
	if req.Method == "notifications/initialized" || (strings.HasPrefix(req.Method, "notifications/") && isNotification) {
		return nil
	}
	if req.Method == "" {
		if isNotification {
			return nil
		}
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error: &rpcError{
				Code:    errCodeInvalidRequest,
				Message: "missing method",
			},
		}
	}

	switch req.Method {
	case "initialize":
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": ProtocolVersion,
				"capabilities": map[string]any{
					"tools": map[string]any{},
				},
				"serverInfo": map[string]any{
					"name":    s.name,
					"version": s.version,
				},
			},
		}

	case "ping":
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{},
		}

	case "tools/list":
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"tools": s.tools,
			},
		}

	case "tools/call":
		var params struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &params); err != nil || strings.TrimSpace(params.Name) == "" {
			return &rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error: &rpcError{
					Code:    errCodeInvalidParams,
					Message: "tools/call requires a valid 'name' and optional 'arguments' object",
				},
			}
		}
		toolRes, rpcErr := s.dispatchTool(params.Name, params.Arguments)
		if rpcErr != nil {
			return &rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   rpcErr,
			}
		}
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  toolRes,
		}

	default:
		if isNotification {
			return nil
		}
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error: &rpcError{
				Code:    errCodeMethodNotFound,
				Message: fmt.Sprintf("method not found: %s", req.Method),
			},
		}
	}
}

func (s *Server) dispatchTool(name string, rawArgs json.RawMessage) (*ToolCallResult, *rpcError) {
	if len(bytes.TrimSpace(rawArgs)) == 0 {
		rawArgs = json.RawMessage("{}")
	}

	var (
		payload any
		err     error
	)
	switch name {
	case "atnp_verify_genesis":
		payload, err = s.toolVerifyGenesis(rawArgs)
	case "atnp_conformance_check":
		payload, err = s.toolConformanceCheck(rawArgs)
	case "atnp_verify_delegation":
		payload, err = s.toolVerifyDelegation(rawArgs)
	case "atnp_screen_message":
		payload, err = s.toolScreenMessage(rawArgs)
	case "atnp_estimate_quota":
		payload, err = s.toolEstimateQuota(rawArgs)
	case "atnp_inspect_peer":
		payload, err = s.toolInspectPeer(rawArgs)
	default:
		return nil, &rpcError{
			Code:    errCodeInvalidParams,
			Message: fmt.Sprintf("unknown tool: %s", name),
		}
	}

	if err != nil {
		return &ToolCallResult{
			Content: []ContentItem{{Type: "text", Text: fmt.Sprintf("error: %v", err)}},
			IsError: true,
		}, nil
	}

	pretty, merr := json.MarshalIndent(payload, "", "  ")
	if merr != nil {
		return &ToolCallResult{
			Content: []ContentItem{{Type: "text", Text: fmt.Sprintf("marshal error: %v", merr)}},
			IsError: true,
		}, nil
	}
	return &ToolCallResult{
		Content: []ContentItem{{Type: "text", Text: string(pretty)}},
	}, nil
}

// ============================================================================
// Tool 1: atnp_verify_genesis (+ exported VerifyGenesisFile helper for CLI)
// ============================================================================

// GenesisDocument matches protocol/genesis/atnp-genesis-v0.1.json.
type GenesisDocument struct {
	Protocol              string             `json:"protocol"`
	GenesisID             string             `json:"genesis_id"`
	Inscription           string             `json:"inscription"`
	FounderAttribution    string             `json:"founder_attribution"`
	ArchivalDOI           string             `json:"archival_doi"`
	RepositoryURL         string             `json:"repository_url"`
	ProtocolSiteURL       string             `json:"protocol_site_url"`
	FounderPublicIdentity model.NodeIdentity `json:"founder_public_identity"`
	RootProject           model.RootProject  `json:"root_project"`
	ZeroPrivilegeNote     string             `json:"zero_privilege_note"`
}

// GenesisVerificationResult summarizes offline verification of Genesis #0.
type GenesisVerificationResult struct {
	Valid                   bool     `json:"valid"`
	File                    string   `json:"file"`
	Protocol                string   `json:"protocol"`
	GenesisID               string   `json:"genesis_id"`
	Title                   string   `json:"title"`
	FounderAttribution      string   `json:"founder_attribution"`
	FounderPseudonym        string   `json:"founder_pseudonym"`
	FounderRootNodeID       string   `json:"founder_root_node_id"`
	FounderKeyID            string   `json:"founder_key_id"`
	ContentHash             string   `json:"content_hash"`
	OriginProofValid        bool     `json:"origin_proof_valid"`
	OriginProofStatus       string   `json:"origin_proof_status"`
	OriginProofReason       string   `json:"origin_proof_reason,omitempty"`
	IdentityChainValid      bool     `json:"identity_chain_valid"`
	NodeIDDerivationValid   bool     `json:"node_id_derivation_valid"`
	Inscription             string   `json:"inscription"`
	ArchivalDOI             string   `json:"archival_doi,omitempty"`
	NoGlobalAuthorityNotice string   `json:"no_global_authority_notice,omitempty"`
	OpenQuestionsCount      int      `json:"open_questions_count"`
	OpenQuestions           []string `json:"open_questions"`
	Error                   string   `json:"error,omitempty"`
}

// VerifyGenesisFile offline-verifies a Genesis RootProject JSON file, checking
// Founder NodeID derivation, identity rotation chain, SHA-384 ContentHash, and
// Ed25519 OriginProof signature.
func VerifyGenesisFile(path string) (*GenesisVerificationResult, error) {
	if strings.TrimSpace(path) == "" {
		path = DefaultGenesisPath
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read genesis file %q: %w", path, err)
	}
	var doc GenesisDocument
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("decode genesis JSON %q: %w", path, err)
	}

	res := &GenesisVerificationResult{
		File:                    path,
		Protocol:                doc.Protocol,
		GenesisID:               doc.GenesisID,
		Title:                   doc.RootProject.Title,
		FounderAttribution:      doc.FounderAttribution,
		FounderPseudonym:        doc.FounderPublicIdentity.Pseudonym,
		FounderRootNodeID:       doc.FounderPublicIdentity.NodeID,
		FounderKeyID:            doc.FounderPublicIdentity.ActiveKeyID,
		ContentHash:             doc.RootProject.OriginProof.ContentHash,
		Inscription:             doc.Inscription,
		ArchivalDOI:             doc.ArchivalDOI,
		NoGlobalAuthorityNotice: doc.RootProject.OriginProof.NoGlobalAuthorityNotice,
		OpenQuestionsCount:      len(doc.RootProject.OpenQuestions),
		OpenQuestions:           doc.RootProject.OpenQuestions,
	}

	var errs []string
	if err := crypto.VerifyRotationChain(doc.FounderPublicIdentity, nil); err != nil {
		errs = append(errs, fmt.Sprintf("identity chain: %v", err))
	} else {
		res.IdentityChainValid = true
	}

	derivedMatch := false
	for _, k := range doc.FounderPublicIdentity.Keys {
		if k.Purpose != model.KeyPurposeSigning {
			continue
		}
		pubBytes, derr := hex.DecodeString(k.PublicKey)
		if derr == nil && crypto.DeriveNodeID(pubBytes) == doc.FounderPublicIdentity.NodeID {
			derivedMatch = true
			break
		}
	}
	res.NodeIDDerivationValid = derivedMatch
	if !derivedMatch {
		errs = append(errs, "founder_public_identity.node_id does not match SHA-384 derivation of signing public key")
	}

	sigRes, sigErr := crypto.VerifyRootProjectOrigin(doc.FounderPublicIdentity, doc.RootProject)
	res.OriginProofValid = sigErr == nil && sigRes.Valid
	res.OriginProofStatus = sigRes.Status
	res.OriginProofReason = sigRes.Reason
	if sigErr != nil || !sigRes.Valid {
		errs = append(errs, fmt.Sprintf("origin proof: %s (%v)", sigRes.Reason, sigErr))
	}

	res.Valid = res.IdentityChainValid && res.NodeIDDerivationValid && res.OriginProofValid
	if len(errs) > 0 {
		res.Error = strings.Join(errs, "; ")
	}
	return res, nil
}

func (s *Server) toolVerifyGenesis(rawArgs json.RawMessage) (any, error) {
	var args struct {
		File string `json:"file"`
	}
	if err := json.Unmarshal(rawArgs, &args); err != nil {
		return nil, fmt.Errorf("invalid arguments: %w", err)
	}
	return VerifyGenesisFile(args.File)
}

// ============================================================================
// Tool 2: atnp_conformance_check
// ============================================================================

func (s *Server) toolConformanceCheck(rawArgs json.RawMessage) (any, error) {
	var args struct {
		TargetURL string `json:"target_url"`
	}
	if err := json.Unmarshal(rawArgs, &args); err != nil {
		return nil, fmt.Errorf("invalid arguments: %w", err)
	}

	var (
		rep *conformance.ConformanceReport
		err error
	)
	if strings.TrimSpace(args.TargetURL) != "" {
		rep, err = conformance.RunAgainstURL(strings.TrimSpace(args.TargetURL))
	} else {
		rep, err = conformance.RunSelfConformance()
	}
	// Return the structured ConformanceReport even if one or more checks failed
	// so the agent can inspect every pass/fail check in detail.
	if rep != nil {
		return rep, nil
	}
	return nil, err
}

// ============================================================================
// Tool 3: atnp_verify_delegation
// ============================================================================

type delegationCheckResult struct {
	Valid                   bool                         `json:"valid"`
	DelegationSignatureOK   bool                         `json:"delegation_signature_ok"`
	RootNodeID              string                       `json:"root_node_id"`
	DelegationID            string                       `json:"delegation_id"`
	OperationalNodeID       string                       `json:"operational_node_id"`
	OperationalKeyID        string                       `json:"operational_key_id"`
	RequestedScope          model.DelegationScope        `json:"requested_scope"`
	EvaluatedAt             time.Time                    `json:"evaluated_at"`
	WithinTemporalWindow    bool                         `json:"within_temporal_window"`
	ScopeForbidden          bool                         `json:"scope_forbidden"`
	ScopeAllowed            bool                         `json:"scope_allowed"`
	Revoked                 bool                         `json:"revoked"`
	HistoricalPreRevocation bool                         `json:"historical_pre_revocation"`
	VerifiedRevocations     int                          `json:"verified_revocations"`
	IgnoredRevocations      int                          `json:"ignored_revocations"`
	EarliestRevocationAt    *time.Time                   `json:"earliest_revocation_at,omitempty"`
	Reason                  string                       `json:"reason"`
	OperationalSigResult    *model.ChainVerificationResult `json:"operational_signature_result,omitempty"`
}

func (s *Server) toolVerifyDelegation(rawArgs json.RawMessage) (any, error) {
	var args struct {
		Delegation           model.DelegationSession   `json:"delegation"`
		Revocations          []model.RevocationSession `json:"revocations"`
		Scope                model.DelegationScope     `json:"scope"`
		AtTime               string                    `json:"at_time"`
		OperationalSignature *model.Signature          `json:"operational_signature"`
	}
	if err := json.Unmarshal(rawArgs, &args); err != nil {
		return nil, fmt.Errorf("invalid arguments: %w", err)
	}
	if strings.TrimSpace(string(args.Scope)) == "" {
		return nil, errors.New("scope is required")
	}

	evalTime := time.Now().UTC()
	if strings.TrimSpace(args.AtTime) != "" {
		parsed, err := time.Parse(time.RFC3339, strings.TrimSpace(args.AtTime))
		if err != nil {
			return nil, fmt.Errorf("invalid at_time (expected RFC3339): %w", err)
		}
		evalTime = parsed.UTC()
	}

	d := args.Delegation
	res := &delegationCheckResult{
		RootNodeID:        d.RootNodeID,
		DelegationID:      d.ID,
		OperationalNodeID: d.OperationalNodeID,
		OperationalKeyID:  d.OperationalKeyID,
		RequestedScope:    args.Scope,
		EvaluatedAt:       evalTime,
	}

	if err := crypto.VerifyDelegationSession(d); err != nil {
		res.Valid = false
		res.DelegationSignatureOK = false
		res.Reason = fmt.Sprintf("delegation verification failed: %v", err)
		return res, nil
	}
	res.DelegationSignatureOK = true

	// Temporal window check.
	if !evalTime.Before(d.IssuedAt.UTC()) && !evalTime.After(d.ExpiresAt.UTC()) {
		res.WithinTemporalWindow = true
	}

	// Forbidden & allowed scope checks.
	if model.IsForbiddenDelegationScope(args.Scope) {
		res.ScopeForbidden = true
	}
	for _, f := range d.ForbiddenScopes {
		if f == args.Scope {
			res.ScopeForbidden = true
			break
		}
	}
	for _, a := range d.AllowedScopes {
		if a == args.Scope {
			res.ScopeAllowed = true
			break
		}
	}

	// Evaluate revocations.
	var earliestRev *time.Time
	var revReason string
	for _, rev := range args.Revocations {
		if rev.RootNodeID != d.RootNodeID {
			res.IgnoredRevocations++
			continue
		}
		if rev.DelegationID != d.ID && rev.OperationalKeyID != d.OperationalKeyID {
			res.IgnoredRevocations++
			continue
		}
		if err := crypto.VerifyRevocationSession(rev); err != nil {
			res.IgnoredRevocations++
			continue
		}
		res.VerifiedRevocations++
		eff := rev.EffectiveAt.UTC()
		if earliestRev == nil || eff.Before(*earliestRev) {
			t := eff
			earliestRev = &t
			revReason = rev.Reason
		}
	}
	res.EarliestRevocationAt = earliestRev

	if !res.WithinTemporalWindow {
		res.Valid = false
		res.Reason = fmt.Sprintf("evaluated_at %s outside delegation window [%s, %s]",
			evalTime.Format(time.RFC3339), d.IssuedAt.UTC().Format(time.RFC3339), d.ExpiresAt.UTC().Format(time.RFC3339))
		return res, nil
	}
	if res.ScopeForbidden {
		res.Valid = false
		res.Reason = fmt.Sprintf("scope %q is a root-only forbidden scope and cannot be delegated", args.Scope)
		return res, nil
	}
	if !res.ScopeAllowed {
		res.Valid = false
		res.Reason = fmt.Sprintf("scope %q is not present in delegation allowed_scopes", args.Scope)
		return res, nil
	}

	if earliestRev != nil {
		if !evalTime.Before(*earliestRev) {
			res.Valid = false
			res.Revoked = true
			res.Reason = fmt.Sprintf("delegation revoked at %s (%s); action at %s rejected",
				earliestRev.Format(time.RFC3339), revReason, evalTime.Format(time.RFC3339))
			return res, nil
		}
		res.HistoricalPreRevocation = true
	}

	if args.OperationalSignature != nil {
		opRes := crypto.VerifyOperationalSignature(nil, *args.OperationalSignature, args.Scope, d, args.Revocations, evalTime)
		res.OperationalSigResult = &opRes
		res.Valid = opRes.Valid
		res.Reason = opRes.Reason
		return res, nil
	}

	res.Valid = true
	if res.HistoricalPreRevocation {
		res.Reason = fmt.Sprintf("valid historical delegation before revocation effective_at %s", earliestRev.Format(time.RFC3339))
	} else {
		res.Reason = "delegation valid for requested scope and timestamp"
	}
	return res, nil
}

// ============================================================================
// Tool 4: atnp_screen_message
// ============================================================================

type baselineMessageInput struct {
	Body         string  `json:"body"`
	Summary      string  `json:"summary"`
	SenderNodeID string  `json:"sender_node_id"`
	OriginNodeID string  `json:"origin_node_id"`
	SenderTrust  float64 `json:"sender_trust"`
}

func (s *Server) toolScreenMessage(rawArgs json.RawMessage) (any, error) {
	var args struct {
		BaselineText        string                 `json:"baseline_text"`
		BaselineMessages    []baselineMessageInput `json:"baseline_messages"`
		CandidateText       string                 `json:"candidate_text"`
		CandidateSummary    string                 `json:"candidate_summary"`
		CandidateSenderID   string                 `json:"candidate_sender_id"`
		CandidateOriginID   string                 `json:"candidate_origin_id"`
		SenderTrust         float64                `json:"sender_trust"`
		IsForwarded         bool                   `json:"is_forwarded"`
		RecommenderNodeID   string                 `json:"recommender_node_id"`
	}
	if err := json.Unmarshal(rawArgs, &args); err != nil {
		return nil, fmt.Errorf("invalid arguments: %w", err)
	}
	if strings.TrimSpace(args.CandidateText) == "" && strings.TrimSpace(args.CandidateSummary) == "" {
		return nil, errors.New("candidate_text is required")
	}

	eng := screen.NewEngine("node:mcp-screener")

	baselineResults := make([]model.ScreenResult, 0)
	if strings.TrimSpace(args.BaselineText) != "" {
		bMsg := model.PropagationMessage{
			MessageID:      "baseline-0",
			Kind:           model.MsgOriginal,
			SenderNodeID:   "node:baseline-0",
			OriginNodeID:   "node:origin-0",
			PayloadBody:    args.BaselineText,
			PayloadBytes:   int64(len(args.BaselineText)),
			CreatedAt:      time.Now().UTC(),
		}
		baselineResults = append(baselineResults, eng.Screen(bMsg, 0.5, false, ""))
	}

	for i, bm := range args.BaselineMessages {
		if strings.TrimSpace(bm.Body) == "" && strings.TrimSpace(bm.Summary) == "" {
			continue
		}
		sid := bm.SenderNodeID
		if sid == "" {
			sid = fmt.Sprintf("node:baseline-%d", i+1)
		}
		oid := bm.OriginNodeID
		if oid == "" {
			oid = fmt.Sprintf("node:origin-%d", i+1)
		}
		trust := bm.SenderTrust
		if trust == 0 {
			trust = 0.5
		}
		bMsg := model.PropagationMessage{
			MessageID:      fmt.Sprintf("baseline-%d", i+1),
			Kind:           model.MsgOriginal,
			SenderNodeID:   sid,
			OriginNodeID:   oid,
			PayloadSummary: bm.Summary,
			PayloadBody:    bm.Body,
			PayloadBytes:   int64(len(bm.Summary) + len(bm.Body)),
			CreatedAt:      time.Now().UTC(),
		}
		baselineResults = append(baselineResults, eng.Screen(bMsg, trust, false, ""))
	}

	candSender := strings.TrimSpace(args.CandidateSenderID)
	if candSender == "" {
		candSender = "node:candidate"
	}
	candOrigin := strings.TrimSpace(args.CandidateOriginID)
	if candOrigin == "" {
		candOrigin = candSender
	}

	candMsg := model.PropagationMessage{
		MessageID:      "candidate-1",
		Kind:           model.MsgOriginal,
		SenderNodeID:   candSender,
		OriginNodeID:   candOrigin,
		PayloadSummary: args.CandidateSummary,
		PayloadBody:    args.CandidateText,
		PayloadBytes:   int64(len(args.CandidateSummary) + len(args.CandidateText)),
		CreatedAt:      time.Now().UTC(),
	}
	candResult := eng.Screen(candMsg, args.SenderTrust, args.IsForwarded, args.RecommenderNodeID)

	return map[string]any{
		"baseline_count":   len(baselineResults),
		"candidate_result": candResult,
	}, nil
}

// ============================================================================
// Tool 5: atnp_estimate_quota
// ============================================================================

func (s *Server) toolEstimateQuota(rawArgs json.RawMessage) (any, error) {
	var args struct {
		PayloadText                 string            `json:"payload_text"`
		PayloadBytes                int64             `json:"payload_bytes"`
		RecipientCount              int               `json:"recipient_count"`
		Kind                        model.MessageKind `json:"kind"`
		IsCorrection                bool              `json:"is_correction"`
		MaxMessages                 int               `json:"max_messages"`
		MaxBytes                    int64             `json:"max_bytes"`
		ReservedForCorrections      int               `json:"reserved_for_corrections"`
		ReservedBytesForCorrections int64             `json:"reserved_bytes_for_corrections"`
		AlreadySentMessages         int               `json:"already_sent_messages"`
		AlreadySentBytes            int64             `json:"already_sent_bytes"`
	}
	if err := json.Unmarshal(rawArgs, &args); err != nil {
		return nil, fmt.Errorf("invalid arguments: %w", err)
	}
	if args.RecipientCount <= 0 {
		return nil, errors.New("recipient_count must be >= 1")
	}

	cfg := node.DefaultQuotaConfig()
	if args.MaxMessages > 0 {
		cfg.MaxMessages = args.MaxMessages
	}
	if args.MaxBytes > 0 {
		cfg.MaxBytes = args.MaxBytes
	}
	if args.ReservedForCorrections > 0 {
		cfg.ReservedForCorrections = args.ReservedForCorrections
	}
	if args.ReservedBytesForCorrections > 0 {
		cfg.ReservedBytesForCorrections = args.ReservedBytesForCorrections
	}
	if cfg.ReservedForCorrections > cfg.MaxMessages {
		cfg.ReservedForCorrections = 0
	}
	if cfg.ReservedBytesForCorrections > cfg.MaxBytes {
		cfg.ReservedBytesForCorrections = 0
	}

	ledger, err := quota.NewLedger("node:mcp-estimator", cfg)
	if err != nil {
		return nil, fmt.Errorf("init quota ledger: %w", err)
	}

	// Simulate prior same-day consumption if requested.
	if args.AlreadySentMessages > 0 {
		perMsgBytes := int64(1)
		if args.AlreadySentBytes > 0 {
			perMsgBytes = args.AlreadySentBytes / int64(args.AlreadySentMessages)
			if perMsgBytes <= 0 {
				perMsgBytes = 1
			}
		}
		peers := make([]string, args.AlreadySentMessages)
		for i := range peers {
			peers[i] = fmt.Sprintf("peer-prior-%d", i+1)
		}
		priorMsg := model.PropagationMessage{
			MessageID:    "prior-sim",
			Kind:         model.MsgOriginal,
			PayloadBytes: perMsgBytes,
		}
		if err := ledger.Consume(priorMsg, peers); err != nil {
			return nil, fmt.Errorf("simulate prior consumption: %w", err)
		}
	}

	payloadBytes := args.PayloadBytes
	if payloadBytes <= 0 {
		payloadBytes = int64(len(args.PayloadText))
		if payloadBytes <= 0 {
			payloadBytes = 1
		}
	}
	kind := args.Kind
	if kind == "" {
		if args.IsCorrection {
			kind = model.MsgCorrection
		} else {
			kind = model.MsgOriginal
		}
	}

	msg := model.PropagationMessage{
		MessageID:    "estimate-candidate",
		Kind:         kind,
		PayloadBody:  args.PayloadText,
		PayloadBytes: payloadBytes,
		IsCorrection: args.IsCorrection,
	}
	est := ledger.Estimate(msg, args.RecipientCount)

	return map[string]any{
		"recipient_count": args.RecipientCount,
		"payload_bytes":   payloadBytes,
		"kind":            kind,
		"is_correction":   args.IsCorrection || kind == model.MsgCorrection || kind == model.MsgChallenge,
		"quota_config": map[string]any{
			"max_messages":                   cfg.MaxMessages,
			"max_bytes":                      cfg.MaxBytes,
			"reserved_for_corrections":       cfg.ReservedForCorrections,
			"reserved_bytes_for_corrections": cfg.ReservedBytesForCorrections,
		},
		"estimate": est,
	}, nil
}

// ============================================================================
// Tool 6: atnp_inspect_peer
// ============================================================================

type peerInspectionResult struct {
	PeerURL              string                   `json:"peer_url"`
	Verified             bool                     `json:"verified"`
	ProtocolHeader       string                   `json:"protocol_header,omitempty"`
	NodeIDHeader         string                   `json:"node_id_header,omitempty"`
	ProtocolDescriptor   *node.ProtocolDescriptor `json:"protocol_descriptor,omitempty"`
	Identity             *model.NodeIdentity      `json:"identity,omitempty"`
	IdentityChainValid   bool                     `json:"identity_chain_valid"`
	HandshakeVerified    bool                     `json:"handshake_verified"`
	HandshakeChallengeID string                   `json:"handshake_challenge_id,omitempty"`
	HandshakeKeyID       string                   `json:"handshake_key_id,omitempty"`
	Error                string                   `json:"error,omitempty"`
}

func (s *Server) toolInspectPeer(rawArgs json.RawMessage) (any, error) {
	var args struct {
		PeerURL string `json:"peer_url"`
	}
	if err := json.Unmarshal(rawArgs, &args); err != nil {
		return nil, fmt.Errorf("invalid arguments: %w", err)
	}
	baseURL := strings.TrimRight(strings.TrimSpace(args.PeerURL), "/")
	if baseURL == "" {
		return nil, errors.New("peer_url is required")
	}

	res := &peerInspectionResult{PeerURL: baseURL}

	// 1. GET /p2p/protocol
	protoResp, err := s.httpClient.Get(baseURL + "/p2p/protocol")
	if err != nil {
		return nil, fmt.Errorf("GET /p2p/protocol: %w", err)
	}
	defer protoResp.Body.Close()
	if protoResp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(protoResp.Body, 4096))
		return nil, fmt.Errorf("GET /p2p/protocol HTTP %d: %s", protoResp.StatusCode, strings.TrimSpace(string(body)))
	}
	res.ProtocolHeader = protoResp.Header.Get("X-ATNP-Protocol")
	res.NodeIDHeader = protoResp.Header.Get("X-ATNP-Node-ID")
	var desc node.ProtocolDescriptor
	if err := json.NewDecoder(protoResp.Body).Decode(&desc); err != nil {
		return nil, fmt.Errorf("decode /p2p/protocol: %w", err)
	}
	res.ProtocolDescriptor = &desc

	// 2. GET /p2p/identity
	idResp, err := s.httpClient.Get(baseURL + "/p2p/identity")
	if err != nil {
		return nil, fmt.Errorf("GET /p2p/identity: %w", err)
	}
	defer idResp.Body.Close()
	if idResp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(idResp.Body, 4096))
		return nil, fmt.Errorf("GET /p2p/identity HTTP %d: %s", idResp.StatusCode, strings.TrimSpace(string(body)))
	}
	var peerID model.NodeIdentity
	if err := json.NewDecoder(idResp.Body).Decode(&peerID); err != nil {
		return nil, fmt.Errorf("decode /p2p/identity: %w", err)
	}
	res.Identity = &peerID
	if err := crypto.VerifyRotationChain(peerID, nil); err != nil {
		res.Error = fmt.Sprintf("identity rotation chain invalid: %v", err)
		return res, nil
	}
	res.IdentityChainValid = true

	// 3. POST /p2p/handshake (live Ed25519 challenge-response)
	nonce, err := crypto.NewChallengeNonce()
	if err != nil {
		return nil, fmt.Errorf("generate challenge nonce: %w", err)
	}
	challengeID := "hs-mcp-" + nonce[:12]
	hsReq := map[string]any{
		"challenge_id":  challengeID,
		"nonce":         nonce,
		"challenger_id": "node:atnp-mcp-inspector",
		"issued_at":     time.Now().UTC(),
	}
	rawHS, err := json.Marshal(hsReq)
	if err != nil {
		return nil, err
	}
	hsResp, err := s.httpClient.Post(baseURL+"/p2p/handshake", "application/json", bytes.NewReader(rawHS))
	if err != nil {
		return nil, fmt.Errorf("POST /p2p/handshake: %w", err)
	}
	defer hsResp.Body.Close()
	if hsResp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(hsResp.Body, 4096))
		res.Error = fmt.Sprintf("POST /p2p/handshake HTTP %d: %s", hsResp.StatusCode, strings.TrimSpace(string(body)))
		return res, nil
	}
	var proof model.ChallengeProof
	if err := json.NewDecoder(hsResp.Body).Decode(&proof); err != nil {
		return nil, fmt.Errorf("decode /p2p/handshake proof: %w", err)
	}
	tracker := crypto.NewNonceTracker(5 * time.Minute)
	if err := crypto.VerifyIdentityProof(peerID, proof, nonce, 2*time.Minute, time.Now().UTC(), tracker); err != nil {
		res.Error = fmt.Sprintf("handshake proof invalid: %v", err)
		return res, nil
	}
	res.HandshakeVerified = true
	res.HandshakeChallengeID = proof.ChallengeID
	res.HandshakeKeyID = proof.KeyID
	res.Verified = res.IdentityChainValid && res.HandshakeVerified && desc.NodeID == peerID.NodeID
	return res, nil
}

// ============================================================================
// Tool Definitions (MCP tools/list schema)
// ============================================================================

func defaultToolDefinitions() []ToolDefinition {
	return []ToolDefinition{
		{
			Name:        "atnp_verify_genesis",
			Description: "Offline-verify an ATNP/0.1 Genesis RootProject JSON file (default: protocol/genesis/atnp-genesis-v0.1.json), returning Founder RootNodeID, SHA-384 ContentHash, Ed25519 OriginProof validity, and the 7 inscribed open questions.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"file": map[string]any{
						"type":        "string",
						"description": "Optional path to Genesis RootProject JSON file (defaults to protocol/genesis/atnp-genesis-v0.1.json).",
					},
				},
			},
		},
		{
			Name:        "atnp_conformance_check",
			Description: "Run the live ATNP/0.1 HTTP conformance suite against any target_url (or self-conformance against an ephemeral local sovereign node if target_url is omitted), returning structured pass/fail checks.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"target_url": map[string]any{
						"type":        "string",
						"description": "Base URL of an ATNP/0.1 peer (e.g. http://127.0.0.1:9000). Omit to run self-conformance.",
					},
				},
			},
		},
		{
			Name:        "atnp_verify_delegation",
			Description: "Verify a Cold-Root DelegationSession (+ optional RevocationSessions) and requested scope at a given timestamp, proving cryptographic validity, temporal boundaries, and forbidden root-only scope enforcement.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"delegation", "scope"},
				"properties": map[string]any{
					"delegation": map[string]any{
						"type":        "object",
						"description": "Signed model.DelegationSession JSON object.",
					},
					"revocations": map[string]any{
						"type":        "array",
						"description": "Optional list of signed model.RevocationSession JSON objects.",
						"items":       map[string]any{"type": "object"},
					},
					"scope": map[string]any{
						"type":        "string",
						"description": "Requested DelegationScope (e.g. publish_sessions, send_messages, modify_root_identity).",
					},
					"at_time": map[string]any{
						"type":        "string",
						"description": "Optional RFC3339 timestamp to evaluate temporal and revocation boundaries (defaults to now UTC).",
					},
					"operational_signature": map[string]any{
						"type":        "object",
						"description": "Optional operational model.Signature to verify end-to-end against the delegation chain.",
					},
				},
			},
		},
		{
			Name:        "atnp_screen_message",
			Description: "Run the bilingual EN/ZH contradiction-preserving local vector pre-screener against baseline message(s) and a candidate message, returning accept_novel, dedup_sybil_cluster, append_delta, or preserve_contradiction.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"candidate_text"},
				"properties": map[string]any{
					"baseline_text": map[string]any{
						"type":        "string",
						"description": "Optional single baseline message text to seed the local screener.",
					},
					"baseline_messages": map[string]any{
						"type":        "array",
						"description": "Optional list of baseline messages ({body, summary, sender_node_id, origin_node_id, sender_trust}).",
						"items":       map[string]any{"type": "object"},
					},
					"candidate_text": map[string]any{
						"type":        "string",
						"description": "Candidate message body to screen.",
					},
					"candidate_summary": map[string]any{
						"type":        "string",
						"description": "Optional candidate message summary.",
					},
					"candidate_sender_id": map[string]any{
						"type":        "string",
						"description": "Optional sender node ID for candidate message.",
					},
					"candidate_origin_id": map[string]any{
						"type":        "string",
						"description": "Optional origin node ID for candidate message.",
					},
					"sender_trust": map[string]any{
						"type":        "number",
						"description": "Local subjective trust in candidate sender (0.0 to 1.0).",
					},
					"is_forwarded": map[string]any{
						"type":        "boolean",
						"description": "Whether the candidate message was forwarded.",
					},
					"recommender_node_id": map[string]any{
						"type":        "string",
						"description": "Optional recommender node ID.",
					},
				},
			},
		},
		{
			Name:        "atnp_estimate_quota",
			Description: "Compute exact ATNP-0003 dual-cap daily quota cost (messages, bytes, general vs protected correction reserve) for a candidate message and recipient count.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"recipient_count"},
				"properties": map[string]any{
					"payload_text": map[string]any{
						"type":        "string",
						"description": "Optional candidate payload text (used to compute payload_bytes if payload_bytes is omitted).",
					},
					"payload_bytes": map[string]any{
						"type":        "integer",
						"description": "Explicit payload size in bytes per recipient.",
					},
					"recipient_count": map[string]any{
						"type":        "integer",
						"description": "Number of target recipients (>= 1).",
					},
					"kind": map[string]any{
						"type":        "string",
						"description": "Message kind (original, correction, challenge, forward, quote, link, root_project, pull_response).",
					},
					"is_correction": map[string]any{
						"type":        "boolean",
						"description": "Whether the message is eligible for the protected correction reserve.",
					},
					"max_messages": map[string]any{
						"type":        "integer",
						"description": "Optional daily message cap override (default 100).",
					},
					"max_bytes": map[string]any{
						"type":        "integer",
						"description": "Optional daily byte cap override (default 1048576).",
					},
					"reserved_for_corrections": map[string]any{
						"type":        "integer",
						"description": "Optional correction reserve message count (default 10).",
					},
					"reserved_bytes_for_corrections": map[string]any{
						"type":        "integer",
						"description": "Optional correction reserve bytes (default 131072).",
					},
					"already_sent_messages": map[string]any{
						"type":        "integer",
						"description": "Optional count of general messages already sent today.",
					},
					"already_sent_bytes": map[string]any{
						"type":        "integer",
						"description": "Optional bytes already sent today.",
					},
				},
			},
		},
		{
			Name:        "atnp_inspect_peer",
			Description: "Query a live ATNP/0.1 peer URL (/p2p/protocol + /p2p/identity + live Ed25519 /p2p/handshake) and return its cryptographically verified protocol descriptor and identity.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"peer_url"},
				"properties": map[string]any{
					"peer_url": map[string]any{
						"type":        "string",
						"description": "Base HTTP URL of the live ATNP/0.1 peer (e.g. http://127.0.0.1:9000).",
					},
				},
			},
		},
	}
}
