package model

import (
	"encoding/json"
	"testing"
	"time"
)

func TestJSONRoundTripAllDomainObjects(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)

	principal := Principal{
		ID:          "prin-alice",
		DisplayName: "Alice",
		Pseudonym:   "alice-dev",
		Kind:        PrincipalHuman,
		CreatedAt:   now,
	}

	node := NodeIdentity{
		NodeID:         "node-alice",
		PrincipalID:    principal.ID,
		Pseudonym:      "alice-dev",
		CreatedAt:      now,
		ActiveKeyID:    "key-ed-1",
		ActiveKEMKeyID: "key-kem-1",
		Keys: []KeyRecord{
			{KeyID: "key-ed-1", Algorithm: AlgEd25519, Purpose: KeyPurposeSigning, PublicKey: "deadbeef", CreatedAt: now},
			{KeyID: "key-kem-1", Algorithm: AlgMLKEM768, Purpose: KeyPurposeKeyExchange, PublicKey: "cafebabe", CreatedAt: now},
		},
		Rotations: []KeyRotationEvent{
			{
				ID:           "rot-1",
				NodeID:       "node-alice",
				OldKeyID:     "key-ed-0",
				NewKeyID:     "key-ed-1",
				NewAlgorithm: AlgEd25519,
				NewPublicKey: "deadbeef",
				Reason:       "scheduled rotation",
				EffectiveAt:  now,
			},
		},
		Revocations: []Revocation{
			{
				ID:              "rev-1",
				NodeID:          "node-alice",
				KeyID:           "key-ed-0",
				Reason:          "retired",
				RevokedAt:       now,
				HistoryCutoffAt: now,
			},
		},
		Taste: TasteProfile{
			Purpose:          "Find reproducible frontend accessibility fixes",
			PreferredSignals: []string{"reproducible_test", "failure_remediation"},
			StyleBiasGuard:   true,
			UpdatedAt:        now,
		},
		PublicTopicIDs: []string{"topic-a11y"},
	}

	proof := ChallengeProof{
		ChallengeID:  "cp-1",
		Nonce:        "nonce-123",
		ChallengerID: "node-bob",
		ResponderID:  "node-alice",
		KeyID:        "key-ed-1",
		Algorithm:    AlgEd25519,
		IssuedAt:     now,
		SignedAt:     now,
		Signature:    "sig-hex",
	}

	session := Session{
		SessionID:       "sess-1",
		OriginSessionID: "sess-1",
		RootProjectID:   "proj-root-1",
		TopicID:         "topic-a11y",
		DeclaredNodeID:  "node-alice",
		Title:           "Fix keyboard focus trap in modal",
		Summary:         "Diagnosed and fixed focus trap with regression test",
		Status:          SessionRemediated,
		StartedAt:       now,
		RoleClaims: []RoleClaim{
			{Role: RoleTasker, PrincipalID: "prin-client", NodeID: "node-client", Scope: "requirements", DeclaredAt: now},
			{Role: RoleAuthorizer, PrincipalID: "prin-client", NodeID: "node-client", Scope: "deployment", DeclaredAt: now},
			{Role: RoleOperator, PrincipalID: "prin-alice", NodeID: "node-alice", Scope: "implementation", DeclaredAt: now},
			{Role: RoleCommitter, PrincipalID: "prin-alice", NodeID: "node-alice", Scope: "delivery", DeclaredAt: now},
		},
		AIAttribution: AIAttribution{
			HumanJudgments: []string{"Decided ARIA dialog pattern and keyboard trap test cases"},
			ModelSuggestions: []ModelContribution{
				{ModelName: "example-llm", Role: "code_draft", Summary: "Drafted initial focus sentinel"},
			},
			AgentHarnessActions: []HarnessAction{
				{
					HarnessName:      "local-runner",
					PermittedScope:   "run unit tests in sandbox",
					RequestedByModel: "go test ./...",
					ObservedEffect:   "all 12 tests passed",
					ExternalAuditRef: "ci-run-991",
					ExecutedAt:       now,
				},
			},
			UncertaintyBounds:        []string{"Minor refactor suggestions merged iteratively"},
			IndependentWorkSupported: true,
		},
		Claims: []Claim{
			{
				ID:                    "claim-1",
				Statement:             "Modal no longer traps keyboard focus on Escape",
				Premises:              []string{"DOM has focusable trigger"},
				FalsificationCriteria: "Escape key fails to restore focus to trigger",
				Status:                ClaimVerified,
				CreatedAt:             now,
			},
		},
		Artifacts: []Artifact{
			{ID: "art-1", Kind: ArtifactTestLog, Name: "focus_test.log", ContentHash: "sha384-abc", SizeBytes: 1024, CreatedAt: now},
		},
		TotalAttempts: 3,
		ShownAttempts: 3,
		PrivacyEnvelope: PrivacyEnvelope{
			Visibility:      VisibilityRestricted,
			CipherAlgorithm: AlgAES256,
			KEMAlgorithm:    AlgMLKEM768,
			DisclosureGrants: []DisclosureGrant{
				{GrantID: "dg-1", GranteeNodeID: "node-bob", AllowedScopes: []string{"test_log"}, Purpose: "verification", IssuedAt: now},
			},
			LimitationNotice: "Client proprietary stylesheet redacted",
		},
		VersionHash: "sha384-sess1",
	}

	topic := Topic{
		TopicID:           "topic-a11y",
		OwnerNodeID:       "node-alice",
		Visibility:        VisibilityPrivateLocal,
		Kind:              TopicQuestion,
		Title:             "Low-vision modal navigation",
		Description:       "Private research on screen magnifier ergonomics",
		AcceptingRequests: false,
		CreatedAt:         now,
		UpdatedAt:         now,
	}

	edge := TrustEdge{
		EdgeID:     "edge-1",
		FromNodeID: "node-bob",
		ToNodeID:   "node-alice",
		TopicScope: "frontend-a11y",
		TrustLevel: 0.72,
		Dimensions: TrustDimensions{
			Competence:        0.8,
			Honesty:           0.85,
			InterestAlignment: 0.7,
			DomainJudgment:    0.75,
			Helpfulness:       0.9,
			ComputeCapacity:   0.2,
		},
		EvidenceRefs: []string{"sess-1"},
		Provenance: []ProvenanceHop{
			{NodeID: "node-alice", Role: ProvenanceOrigin, VerifiedOriginal: true, Timestamp: now},
			{NodeID: "node-carol", Role: ProvenanceDirectVerifier, VerifiedOriginal: true, SharedInterestWithTarget: false, Timestamp: now},
		},
		AcceptsEvidenceNotConclusion: false,
		CreatedAt:                    now,
		UpdatedAt:                    now,
	}

	budget := ResourceBudget{
		NodeID: "node-bob",
		Limits: ResourceAllocation{TimeSeconds: 3600, Tokens: 100000, GPUSeconds: 3600},
		Used:   ResourceAllocation{TimeSeconds: 120, Tokens: 4500, GPUSeconds: 0},
		ExplorationReserveRatio: 0.2,
		UpdatedAt:               now,
	}

	grant := AttentionGrant{
		GrantID:             "grant-1",
		GrantorNodeID:       "node-bob",
		GranteeNodeID:       "node-suspect",
		Capabilities:        []AttentionCapability{CapReadSummary, CapReproduce},
		Purpose:             PurposeInvestigateRisk,
		CountsAsEndorsement: false,
		BudgetAllocated:     ResourceAllocation{TimeSeconds: 300, Tokens: 5000},
		GrantedAt:           now,
	}

	challenge := Challenge{
		ChallengeID:             "chal-1",
		ChallengerNodeID:        "node-newcomer",
		ChallengerTrustAtFiling: 0.0,
		ReviewSessionID:         "sess-review-1",
		TargetID:                "sess-1",
		TargetKind:              "session",
		TargetVersionHash:       "sha384-sess1",
		CheckedScope:            "Reproduced modal Escape handling in Safari 18",
		Evidence: []EvidenceItem{
			{ID: "ev-1", Kind: "counterexample", Summary: "Shadow DOM trigger loses focus", IndependentSource: true},
		},
		Uncertainties: []string{"Not tested on Firefox ESR"},
		Status:        ChallengeOpen,
		CreatedAt:     now,
		UpdatedAt:     now,
	}

	msg := PropagationMessage{
		MessageID:        "msg-1",
		Kind:             MsgCitation,
		SenderNodeID:     "node-carol",
		RecipientNodeIDs: []string{"node-bob"},
		TopicID:          "topic-a11y",
		CitationIntent:   IntentVerify,
		OriginNodeID:     "node-alice",
		PayloadSummary:   "Verified focus trap fix",
		PayloadBody:      "Reproduced locally and confirmed.",
		PayloadBytes:     128,
		CreatedAt:        now,
	}

	qCfg := QuotaConfig{
		MaxMessages:                 20,
		MaxBytes:                    65536,
		ReservedForCorrections:      3,
		ReservedBytesForCorrections: 8192,
		ReceiverMaxIngressMessages:  100,
		ReceiverMaxIngressBytes:     524288,
		ReceiverMaxStorageBytes:     1048576,
		ReceiverMaxComputeSeconds:   60,
		DayBoundaryUTC:              "00:00Z",
	}

	qState := QuotaState{
		NodeID:       "node-carol",
		DayKey:       "2026-12-18",
		MessagesSent: 1,
		BytesSent:    128,
		Drafts: []DraftMessage{
			{DraftID: "draft-1", Message: msg, SavedAt: now, ReasonDeferred: "saving last slot", Status: DraftDeferred},
		},
		UpdatedAt: now,
	}

	qEst := QuotaEstimate{
		EstimatedMessages:           1,
		EstimatedBytes:              128,
		RemainingMessages:           19,
		RemainingBytes:              65408,
		RemainingGeneralMessages:    16,
		RemainingGeneralBytes:       57216,
		RemainingCorrectionMessages: 3,
		RemainingCorrectionBytes:    8192,
		Allowed:                     true,
	}

	screen := ScreenResult{
		MessageID:            "msg-2",
		Decision:             ScreenPreserveContradiction,
		ContradictsID:        "msg-1",
		NoveltyScore:         0.82,
		IndependenceScore:    0.95,
		SimilarityScore:      0.91,
		MatchedClusterID:     "cluster-1",
		EscalatedToDeepModel: true,
		Rationale:            "High lexical overlap with msg-1 but opposite conclusion; preserved as contradiction",
		ScreenedAt:           now,
	}

	rootProj := RootProject{
		ProjectID:       "proj-root-1",
		OriginSessionID: "sess-1",
		FounderNodeID:   "node-alice",
		Title:           "Attention-as-Trust Network",
		Vision:          "Decentralized agent goodwill without a central score",
		CreatedAt:       now,
		UpdatedAt:       now,
		OpenQuestions:   []string{"Can attention represent trust without gaming?"},
		SelfChallenges:  []Challenge{challenge},
		Branches: []ProjectBranch{
			{
				BranchID:         "br-1",
				MaintainerNodeID: "node-bob",
				SessionID:        "sess-2",
				Title:            "Quota-aware screening",
				InheritedWhat:    "Core model",
				ChangedWhat:      "Added contradiction detector",
				ChangeRationale:  "Prevent counterexamples from being deduplicated",
				Active:           true,
				CreatedAt:        now,
				UpdatedAt:        now,
			},
		},
		OriginProof: OriginProof{
			ProjectID:               "proj-root-1",
			OriginSessionID:         "sess-1",
			FounderNodeID:           "node-alice",
			KeyID:                   "key-ed-1",
			Algorithm:               AlgEd25519,
			ContentHash:             "sha384-root",
			CreatedAt:               now,
			NoGlobalAuthorityNotice: "Origin proof attests provenance only; never grants global authority.",
		},
	}

	report := ScenarioReport{
		ScenarioID:         "s1-first-help",
		Number:             1,
		Title:              "First Help",
		TitleZH:            "第一次求助",
		ExpectedOutcome:    "Stranger B verifies evidence from A and helps zero-trust newcomer",
		AntiPatternChecked: "B only trusts celebrities; newcomer gets no first chance",
		Passed:             true,
		Summary:            "Newcomer earned first trust edge via reproducible session",
		Evidence:           []string{"edge-1 trust=0.72"},
		Steps: []ScenarioStep{
			{StepNumber: 1, ActorNodeID: "node-newcomer", Action: "submit_solution", TargetID: "sess-1", ObservedResult: "verified", Timestamp: now},
		},
		Snapshots: []NodeSnapshot{
			{NodeID: "node-bob", Label: "after", CapturedAt: now, TrustEdges: []TrustEdge{edge}, QuotaState: qState, ResourceBudget: budget},
		},
		StartedAt:   now,
		CompletedAt: now,
	}

	// Bundle and round-trip through JSON.
	bundle := struct {
		Principal  Principal          `json:"principal"`
		Node       NodeIdentity       `json:"node"`
		Proof      ChallengeProof     `json:"proof"`
		Session    Session            `json:"session"`
		Topic      Topic              `json:"topic"`
		Edge       TrustEdge          `json:"edge"`
		Budget     ResourceBudget     `json:"budget"`
		Grant      AttentionGrant     `json:"grant"`
		Challenge  Challenge          `json:"challenge"`
		Message    PropagationMessage `json:"message"`
		QuotaCfg   QuotaConfig        `json:"quota_cfg"`
		QuotaState QuotaState         `json:"quota_state"`
		QuotaEst   QuotaEstimate      `json:"quota_est"`
		Screen     ScreenResult       `json:"screen"`
		RootProj   RootProject        `json:"root_proj"`
		Report     ScenarioReport     `json:"report"`
	}{
		Principal:  principal,
		Node:       node,
		Proof:      proof,
		Session:    session,
		Topic:      topic,
		Edge:       edge,
		Budget:     budget,
		Grant:      grant,
		Challenge:  challenge,
		Message:    msg,
		QuotaCfg:   qCfg,
		QuotaState: qState,
		QuotaEst:   qEst,
		Screen:     screen,
		RootProj:   rootProj,
		Report:     report,
	}

	raw, err := json.Marshal(bundle)
	if err != nil {
		t.Fatalf("json.Marshal failed: %v", err)
	}

	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("json.Unmarshal failed: %v", err)
	}
	if len(decoded) != 16 {
		t.Fatalf("expected 16 top-level fields in round-trip bundle, got %d", len(decoded))
	}

	// Validate valid domain objects.
	if err := session.Validate(); err != nil {
		t.Errorf("valid session failed Validate: %v", err)
	}
	if err := edge.Validate(); err != nil {
		t.Errorf("valid trust edge failed Validate: %v", err)
	}
	if err := grant.Validate(); err != nil {
		t.Errorf("valid attention grant failed Validate: %v", err)
	}
	if err := challenge.Validate(); err != nil {
		t.Errorf("valid challenge failed Validate: %v", err)
	}
	if err := qCfg.Validate(); err != nil {
		t.Errorf("valid quota config failed Validate: %v", err)
	}
}

func TestValidationInvariants(t *testing.T) {
	t.Run("investigating risk must never count as endorsement", func(t *testing.T) {
		badGrant := AttentionGrant{
			GrantID:             "g-bad",
			GrantorNodeID:       "node-a",
			GranteeNodeID:       "node-scammer",
			Capabilities:        []AttentionCapability{CapReadFullSession},
			Purpose:             PurposeInvestigateRisk,
			CountsAsEndorsement: true,
		}
		if err := badGrant.Validate(); err == nil {
			t.Fatal("expected error when PurposeInvestigateRisk has CountsAsEndorsement=true")
		}
	})

	t.Run("zero-trust challenger allowed when review session attached", func(t *testing.T) {
		c := Challenge{
			ChallengeID:             "c-zero",
			ChallengerNodeID:        "node-brand-new",
			ChallengerTrustAtFiling: 0.0,
			ReviewSessionID:         "sess-rev-1",
			TargetID:                "sess-famous",
			TargetVersionHash:       "sha384-xyz",
			CheckedScope:            "Checked claim 2",
			Status:                  ChallengeOpen,
		}
		if err := c.Validate(); err != nil {
			t.Fatalf("expected zero-trust challenger to be valid, got: %v", err)
		}

		c.ReviewSessionID = ""
		if err := c.Validate(); err == nil {
			t.Fatal("expected error when review_session_id is missing")
		}
	})

	t.Run("trust edge bounds and topic scope", func(t *testing.T) {
		e := TrustEdge{EdgeID: "e1", FromNodeID: "a", ToNodeID: "b", TopicScope: "go", TrustLevel: 0.0}
		if err := e.Validate(); err != nil {
			t.Fatalf("zero initial trust should be valid, got: %v", err)
		}
		e.TrustLevel = 1.5
		if err := e.Validate(); err == nil {
			t.Fatal("expected error for trust_level > 1")
		}
		e.TrustLevel = 0.5
		e.TopicScope = ""
		if err := e.Validate(); err == nil {
			t.Fatal("expected error for missing topic_scope")
		}
	})

	t.Run("quota config validation", func(t *testing.T) {
		q := QuotaConfig{MaxMessages: 10, MaxBytes: 1024, ReservedForCorrections: 11}
		if err := q.Validate(); err == nil {
			t.Fatal("expected error when reserved_for_corrections exceeds max_messages")
		}
	})

	t.Run("all 7 screen decisions are distinct non-empty constants", func(t *testing.T) {
		decisions := []ScreenDecision{
			ScreenAcceptNovel,
			ScreenDedupSybilCluster,
			ScreenClusterIndependent,
			ScreenAppendDelta,
			ScreenPreserveContradiction,
			ScreenTrustedException,
			ScreenRejectBudgetExceeded,
		}
		seen := make(map[ScreenDecision]bool, len(decisions))
		for _, d := range decisions {
			if d == "" {
				t.Fatal("empty ScreenDecision constant")
			}
			if seen[d] {
				t.Fatalf("duplicate ScreenDecision constant: %s", d)
			}
			seen[d] = true
		}
	})
}
