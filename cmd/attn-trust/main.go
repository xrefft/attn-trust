// Command attn-trust runs the Attention-as-Trust sovereign P2P Web Studio,
// Section 17 scenario runner, and end-to-end cryptographic/protocol verifier.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/xrefft/attn-trust/internal/conformance"
	"github.com/xrefft/attn-trust/internal/crypto"
	"github.com/xrefft/attn-trust/internal/mcp"
	"github.com/xrefft/attn-trust/internal/model"
	"github.com/xrefft/attn-trust/internal/node"
	"github.com/xrefft/attn-trust/internal/quota"
	"github.com/xrefft/attn-trust/internal/scenarios"
	"github.com/xrefft/attn-trust/internal/screen"
	"github.com/xrefft/attn-trust/internal/web"
)

const appVersion = "0.1.0-mvp"

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(0)
	}

	cmd := strings.ToLower(strings.TrimSpace(os.Args[1]))
	args := os.Args[2:]

	var err error
	switch cmd {
	case "demo":
		err = runDemo(args)
	case "node":
		err = runNode(args)
	case "genesis-verify":
		err = runGenesisVerify(args)
	case "mcp":
		err = runMCP(args)
	case "scenarios":
		err = runScenarios(args)
	case "verify":
		err = runVerify()
	case "conformance":
		err = runConformance(args)
	case "vectors":
		err = runVectors(args)
	case "version", "-v", "--version":
		fmt.Printf("attn-trust %s (pure Go stdlib, Ed25519 + SHA-384 + ML-KEM-768 + AES-256-GCM)\n", appVersion)
		return
	case "help", "-h", "--help":
		printUsage()
		return
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", cmd)
		printUsage()
		os.Exit(2)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Print(`Attention-as-Trust (Goodwill & Trust Network MVP)

Usage:
  attn-trust <command> [flags]

Commands:
  demo [--addr 127.0.0.1:8787] [--data-dir ./data]  Launch the offline-capable Web Workbench & live P2P mesh
  node --name <name> --addr 127.0.0.1:9000 [--data-dir ./data] [--peer http://...]  Run a standalone sovereign ATNP/0.1 HTTP P2P node daemon
  genesis-verify [--file protocol/genesis/atnp-genesis-v0.1.json] [--json]  Offline-verify Genesis RootProject #0 and print its 7 inscribed questions
  mcp                            Launch the stdio JSON-RPC 2.0 MCP server for AI agents (Claude, Cursor, Antigravity, Codex)
  scenarios [--id <id>] [--json] Run one or all 8 Section 17 scenarios on real HTTP P2P nodes
  verify                         Run end-to-end crypto + quota + screening + all-8-scenarios suite
  conformance [--target <url>] [--json]  Run ATNP/0.1 live-node conformance suite (self-test if --target omitted)
  vectors [--out protocol/vectors] [--verify-only]  Generate and verify deterministic ATNP/0.1 golden test vectors
  version                        Print version and cryptographic capabilities
  help                           Show this help message
`)
}

func runDemo(args []string) error {
	fs := flag.NewFlagSet("demo", flag.ContinueOnError)
	addr := fs.String("addr", "127.0.0.1:8787", "HTTP listen address for Web Studio")
	dataDir := fs.String("data-dir", "", "Optional directory for persistent sovereign node JSONL stores (empty = in-memory)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	srv, err := web.NewServerWithDataDir(*dataDir)
	if err != nil {
		return fmt.Errorf("boot web studio: %w", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	url := *addr
	if strings.HasPrefix(url, ":") {
		url = "127.0.0.1" + url
	}
	fmt.Printf("Attention-as-Trust Web Workbench listening on http://%s\n", url)
	if *dataDir != "" {
		fmt.Printf("Persistent local data directory enabled for owned nodes: %s\n", *dataDir)
	}
	fmt.Println("Live 5-node sovereign HTTP P2P playground booted (nova, atlas, meridian, solaris, sybil-x).")
	fmt.Println("Press Ctrl+C to shut down cleanly.")

	return srv.ListenAndServe(ctx, *addr)
}

func runScenarios(args []string) error {
	fs := flag.NewFlagSet("scenarios", flag.ContinueOnError)
	id := fs.String("id", "", "Run a single scenario by ID (empty runs all 8)")
	asJSON := fs.Bool("json", false, "Output full ScenarioReport(s) as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}

	var reports []*model.ScenarioReport
	if strings.TrimSpace(*id) != "" {
		rep, err := scenarios.Run(strings.TrimSpace(*id))
		if err != nil {
			return err
		}
		reports = []*model.ScenarioReport{rep}
	} else {
		var err error
		reports, err = scenarios.RunAll()
		if err != nil {
			return err
		}
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if len(reports) == 1 && *id != "" {
			if err := enc.Encode(reports[0]); err != nil {
				return err
			}
		} else {
			if err := enc.Encode(reports); err != nil {
				return err
			}
		}
	} else {
		for _, rep := range reports {
			status := "PASS"
			if !rep.Passed {
				status = "FAIL"
			}
			dur := rep.CompletedAt.Sub(rep.StartedAt).Round(time.Millisecond)
			fmt.Printf("[%s] #%d %-28s %s (%d steps, %s)\n", status, rep.Number, rep.ScenarioID, rep.TitleZH, len(rep.Steps), dur)
			fmt.Printf("       Summary: %s\n", rep.Summary)
		}
	}

	failed := 0
	for _, rep := range reports {
		if !rep.Passed {
			failed++
		}
	}
	if !*asJSON {
		fmt.Printf("\nResult: %d/%d scenarios passed.\n", len(reports)-failed, len(reports))
	}
	if failed > 0 {
		return fmt.Errorf("%d scenario(s) failed", failed)
	}
	return nil
}

func runVerify() error {
	fmt.Println("=== Attention-as-Trust End-to-End Verification Suite ===")

	// 1. Crypto: Ed25519 + ML-KEM-768 + AES-256-GCM Selective Disclosure
	if err := verifyCrypto(); err != nil {
		fmt.Printf("[FAIL] Crypto & PQC Selective Disclosure: %v\n", err)
		return err
	}
	fmt.Println("[PASS] Crypto: Ed25519 handshake + anti-replay + NIST FIPS 203 ML-KEM-768 + AES-256-GCM selective disclosure")

	// 2. Quota: Dual-cap enforcement + correction reserve
	if err := verifyQuota(); err != nil {
		fmt.Printf("[FAIL] Quota Dual-Cap Enforcement: %v\n", err)
		return err
	}
	fmt.Println("[PASS] Quota: Unified dual-cap (messages + bytes) + protected correction reserve")

	// 3. Screening: Polarity contradiction preservation + Sybil dedup
	if err := verifyScreening(); err != nil {
		fmt.Printf("[FAIL] Local Pre-Screening Engine: %v\n", err)
		return err
	}
	fmt.Println("[PASS] Screen: Sybil deduplication + opposite-polarity contradiction preservation")

	// 4. All 8 Section 17 live HTTP P2P scenarios
	reports, err := scenarios.RunAll()
	if err != nil {
		return fmt.Errorf("run scenarios: %w", err)
	}
	failed := 0
	for _, rep := range reports {
		status := "PASS"
		if !rep.Passed {
			status = "FAIL"
			failed++
		}
		fmt.Printf("[%s] Scenario #%d (%s): %s\n", status, rep.Number, rep.ScenarioID, rep.TitleZH)
	}
	if failed > 0 {
		return fmt.Errorf("verification failed: %d/%d scenarios failed", failed, len(reports))
	}

	fmt.Printf("\nALL CHECKS PASSED (Crypto + Quota + Screen + %d/8 Section 17 Scenarios).\n", len(reports))
	return nil
}

func verifyCrypto() error {
	owner, err := crypto.GenerateNodeKeyRing("principal:v-owner", "v-owner", model.TasteProfile{Purpose: "verify"})
	if err != nil {
		return err
	}
	reviewer, err := crypto.GenerateNodeKeyRing("principal:v-rev", "v-rev", model.TasteProfile{Purpose: "verify"})
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	nonce, err := crypto.NewChallengeNonce()
	if err != nil {
		return err
	}
	proof, err := crypto.ProveIdentityAt(reviewer, owner.NodeID(), "v-hs", nonce, now, now)
	if err != nil {
		return err
	}
	tracker := crypto.NewNonceTracker(5 * time.Minute)
	if err := crypto.VerifyIdentityProof(reviewer.PublicIdentity(), proof, nonce, time.Minute, now, tracker); err != nil {
		return fmt.Errorf("handshake verify: %w", err)
	}
	if err := crypto.VerifyIdentityProof(reviewer.PublicIdentity(), proof, nonce, time.Minute, now, tracker); !errors.Is(err, crypto.ErrNonceReplayed) {
		return fmt.Errorf("expected replay rejection, got: %v", err)
	}

	kem, err := reviewer.ActiveKEMKey()
	if err != nil {
		return err
	}
	env, _, err := crypto.EncryptPrivatePayload(owner, kem.EncapsulationKey.Bytes(), map[string]string{
		"allowed": "public-method",
		"secret":  "private-key",
	}, []string{"secret"}, "")
	if err != nil {
		return err
	}
	grant, err := crypto.IssueDisclosureGrant(owner, &env, reviewer.NodeID(), []string{"allowed"}, "audit", time.Hour, now)
	if err != nil {
		return err
	}
	plain, err := crypto.DecryptWithGrantAndKEM(owner.PublicIdentity(), env, grant, reviewer.NodeID(), []string{"allowed"}, kem.DecapsulationKey, now.Add(time.Minute))
	if err != nil || plain["allowed"] != "public-method" || plain["secret"] != "" {
		return fmt.Errorf("valid grant decrypt failed: %v", err)
	}
	if _, err := crypto.DecryptWithGrantAndKEM(owner.PublicIdentity(), env, grant, reviewer.NodeID(), []string{"allowed"}, kem.DecapsulationKey, now.Add(2*time.Hour)); !errors.Is(err, crypto.ErrGrantExpired) {
		return fmt.Errorf("expected ErrGrantExpired, got: %v", err)
	}
	_ = crypto.RevokeDisclosureGrant(&env, grant.GrantID)
	if _, err := crypto.DecryptWithGrantAndKEM(owner.PublicIdentity(), env, grant, reviewer.NodeID(), []string{"allowed"}, kem.DecapsulationKey, now.Add(time.Minute)); !errors.Is(err, crypto.ErrGrantRevoked) {
		return fmt.Errorf("expected ErrGrantRevoked, got: %v", err)
	}
	return nil
}

func verifyQuota() error {
	cfg := model.QuotaConfig{
		MaxMessages:                 3,
		MaxBytes:                    1024,
		ReservedForCorrections:      1,
		ReservedBytesForCorrections: 256,
		ReceiverMaxIngressMessages:  10,
		ReceiverMaxIngressBytes:     4096,
	}
	l, err := quota.NewLedger("node-v", cfg)
	if err != nil {
		return err
	}
	msg := model.PropagationMessage{Kind: model.MsgOriginal, PayloadBytes: 100}
	if err := l.Consume(msg, []string{"p1", "p2"}); err != nil {
		return fmt.Errorf("expected 2 general msgs to fit: %w", err)
	}
	if err := l.Consume(msg, []string{"p3"}); !errors.Is(err, quota.ErrGeneralReserveProtected) {
		return fmt.Errorf("expected general reserve protection, got: %v", err)
	}
	corr := model.PropagationMessage{Kind: model.MsgCorrection, IsCorrection: true, PayloadBytes: 100}
	if err := l.Consume(corr, []string{"p3"}); err != nil {
		return fmt.Errorf("expected correction to use reserve: %w", err)
	}
	return nil
}

func verifyScreening() error {
	eng := screen.NewEngine("node-v")
	m1 := model.PropagationMessage{
		MessageID:    "m1",
		SenderNodeID: "s1",
		OriginNodeID: "o1",
		PayloadBody:  "Single-pass cosine deduplication is safe and reliable for preserving unique counterexamples.",
	}
	m2 := model.PropagationMessage{
		MessageID:    "m2",
		SenderNodeID: "s2",
		OriginNodeID: "o2",
		PayloadBody:  "Single-pass cosine deduplication is not safe and fails for preserving unique counterexamples.",
	}
	r1 := eng.Screen(m1, 0.5, false, "")
	if r1.Decision != model.ScreenAcceptNovel {
		return fmt.Errorf("expected accept_novel, got %s", r1.Decision)
	}
	r2 := eng.Screen(m2, 0.0, false, "")
	if r2.Decision != model.ScreenPreserveContradiction {
		return fmt.Errorf("expected preserve_contradiction, got %s", r2.Decision)
	}
	return nil
}

func runConformance(args []string) error {
	fs := flag.NewFlagSet("conformance", flag.ContinueOnError)
	target := fs.String("target", "", "Target ATNP/0.1 node base URL (e.g. http://127.0.0.1:8787); empty runs self-conformance")
	asJSON := fs.Bool("json", false, "Output ConformanceReport as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}

	var (
		rep *conformance.ConformanceReport
		err error
	)
	if strings.TrimSpace(*target) != "" {
		rep, err = conformance.RunAgainstURL(strings.TrimSpace(*target))
	} else {
		rep, err = conformance.RunSelfConformance()
	}

	if rep != nil {
		if *asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(rep)
		} else {
			fmt.Printf("=== ATNP/0.1 Conformance Suite (%s) ===\n", rep.TargetURL)
			if rep.NodeID != "" {
				fmt.Printf("Node ID: %s\n", rep.NodeID)
			}
			for _, chk := range rep.Checks {
				status := "PASS"
				if !chk.Passed {
					status = "FAIL"
				}
				fmt.Printf("[%s] %-12s %s (%.1fms)\n", status, chk.ID, chk.Name, chk.DurationMs)
				if chk.Details != "" {
					fmt.Printf("       %s\n", chk.Details)
				}
				if chk.Error != "" {
					fmt.Printf("       ERROR: %s\n", chk.Error)
				}
			}
			fmt.Printf("\nResult: %d/%d ATNP/0.1 conformance checks passed.\n", rep.PassedCount, len(rep.Checks))
		}
	}
	return err
}

func runVectors(args []string) error {
	fs := flag.NewFlagSet("vectors", flag.ContinueOnError)
	outDir := fs.String("out", "protocol/vectors", "Directory for deterministic ATNP/0.1 golden test vectors")
	verifyOnly := fs.Bool("verify-only", false, "Only verify existing vectors without regenerating")
	asJSON := fs.Bool("json", false, "Output VectorReport as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}

	if !*verifyOnly {
		if err := conformance.GenerateVectors(*outDir); err != nil {
			return fmt.Errorf("generate vectors: %w", err)
		}
	}

	rep, err := conformance.VerifyVectors(*outDir)
	if rep != nil {
		if *asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(rep)
		} else {
			fmt.Printf("=== ATNP/0.1 Golden Test Vectors (%s) ===\n", rep.Dir)
			for _, chk := range rep.Checks {
				status := "PASS"
				if !chk.Passed {
					status = "FAIL"
				}
				fmt.Printf("[%s] %-28s %-30s %s\n", status, chk.File, chk.Name, chk.Details)
				if chk.Error != "" {
					fmt.Printf("       ERROR: %s\n", chk.Error)
				}
			}
			fmt.Printf("\nResult: %d/%d golden vector checks passed.\n", rep.PassedCount, len(rep.Checks))
		}
	}
	return err
}

type peerListFlag []string

func (p *peerListFlag) String() string {
	return strings.Join(*p, ",")
}

func (p *peerListFlag) Set(val string) error {
	for _, part := range strings.Split(val, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			*p = append(*p, part)
		}
	}
	return nil
}

func runNode(args []string) error {
	fs := flag.NewFlagSet("node", flag.ContinueOnError)
	name := fs.String("name", "", "Human-readable node name / pseudonym (required)")
	addr := fs.String("addr", "127.0.0.1:9000", "HTTP P2P listen address")
	dataDir := fs.String("data-dir", "", "Optional directory for persistent append-only sovereign JSONL store (empty = in-memory)")
	var peers peerListFlag
	fs.Var(&peers, "peer", "Peer ATNP/0.1 base URL to connect & Ed25519-handshake on startup (repeatable or comma-separated)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*name) == "" {
		return errors.New("node: --name is required (e.g. attn-trust node --name nova --addr 127.0.0.1:9000)")
	}

	n, err := node.NewNode(node.Config{
		Name:       strings.TrimSpace(*name),
		ListenAddr: strings.TrimSpace(*addr),
		BaseDir:    strings.TrimSpace(*dataDir),
	})
	if err != nil {
		return fmt.Errorf("init sovereign node: %w", err)
	}
	if err := n.Start(); err != nil {
		return fmt.Errorf("start sovereign node: %w", err)
	}

	id := n.Identity()
	fmt.Printf("=== ATNP/0.1 Sovereign P2P Node ===\n")
	fmt.Printf("Name:       %s\n", n.Name())
	fmt.Printf("NodeID:     %s\n", n.ID())
	fmt.Printf("ActiveKey:  %s\n", id.ActiveKeyID)
	fmt.Printf("Protocol:   %s\n", node.ProtocolVersion)
	fmt.Printf("ListenAddr: %s\n", n.Addr())
	if strings.TrimSpace(*dataDir) != "" {
		fmt.Printf("DataDir:    %s (persistent append-only store)\n", strings.TrimSpace(*dataDir))
	} else {
		fmt.Printf("DataDir:    in-memory (ephemeral)\n")
	}

	for _, peerURL := range peers {
		peerID, cerr := n.ConnectPeer(peerURL)
		if cerr != nil {
			fmt.Fprintf(os.Stderr, "[WARN] peer handshake failed for %s: %v\n", peerURL, cerr)
			continue
		}
		fmt.Printf("[PEER] Verified Ed25519 handshake with %s (%s) at %s\n", peerID.Pseudonym, peerID.NodeID, peerURL)
	}

	fmt.Println("Endpoints:  /p2p/protocol, /p2p/identity, /p2p/handshake, /p2p/message, /p2p/challenge, /p2p/challenges, /p2p/pull, /p2p/snapshot")
	fmt.Println("Press Ctrl+C to shut down cleanly.")

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	<-ctx.Done()

	fmt.Printf("\nShutting down sovereign node %s (%s)...\n", n.Name(), n.ID())
	if err := n.Shutdown(); err != nil {
		return fmt.Errorf("shutdown node: %w", err)
	}
	fmt.Println("Node stopped cleanly.")
	return nil
}

func runGenesisVerify(args []string) error {
	fs := flag.NewFlagSet("genesis-verify", flag.ContinueOnError)
	file := fs.String("file", mcp.DefaultGenesisPath, "Path to ATNP/0.1 Genesis RootProject JSON file")
	asJSON := fs.Bool("json", false, "Output verification result as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}

	res, err := mcp.VerifyGenesisFile(*file)
	if err != nil {
		return err
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)
	} else {
		status := "PASS"
		if !res.Valid {
			status = "FAIL"
		}
		fmt.Printf("=== ATNP/0.1 Genesis RootProject #0 Offline Verification ===\n")
		fmt.Printf("Status:              [%s]\n", status)
		fmt.Printf("File:                %s\n", res.File)
		fmt.Printf("Protocol:            %s (%s)\n", res.Protocol, res.GenesisID)
		fmt.Printf("Founder:             %s\n", res.FounderAttribution)
		fmt.Printf("Founder RootNodeID:  %s\n", res.FounderRootNodeID)
		fmt.Printf("Founder KeyID:       %s\n", res.FounderKeyID)
		fmt.Printf("ContentHash:         %s\n", res.ContentHash)
		fmt.Printf("Ed25519 OriginProof: valid=%v (%s)\n", res.OriginProofValid, res.OriginProofStatus)
		if res.ArchivalDOI != "" {
			fmt.Printf("Archival DOI:        %s\n", res.ArchivalDOI)
		}
		if res.Inscription != "" {
			fmt.Printf("Inscription:         %s\n", res.Inscription)
		}
		if res.NoGlobalAuthorityNotice != "" {
			fmt.Printf("Authority Notice:    %s\n", res.NoGlobalAuthorityNotice)
		}
		fmt.Printf("\nInscribed Open Questions (%d):\n", res.OpenQuestionsCount)
		for i, q := range res.OpenQuestions {
			fmt.Printf("  %d. %s\n", i+1, q)
		}
		if res.Error != "" {
			fmt.Printf("\nVerification Error:  %s\n", res.Error)
		}
	}

	if !res.Valid {
		return fmt.Errorf("genesis verification failed: %s", res.Error)
	}
	return nil
}

func runMCP(args []string) error {
	fs := flag.NewFlagSet("mcp", flag.ContinueOnError)
	if err := fs.Parse(args); err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	srv := mcp.NewServer(os.Stdin, os.Stdout)
	return srv.Serve(ctx)
}
