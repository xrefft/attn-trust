package scenarios

import (
	"testing"
)

func TestCatalog(t *testing.T) {
	cat := Catalog()
	if len(cat) != 8 {
		t.Fatalf("expected 8 scenarios in Catalog, got %d", len(cat))
	}
	expectedIDs := []string{
		"first-help",
		"attention-credit",
		"last-send",
		"similar-flood",
		"style-vs-truth",
		"trust-betrayal",
		"founder-offline",
		"no-direct-return",
	}
	for i, want := range expectedIDs {
		if cat[i].ID != want {
			t.Errorf("catalog[%d].ID = %q, want %q", i, cat[i].ID, want)
		}
		if cat[i].Number != i+1 {
			t.Errorf("catalog[%d].Number = %d, want %d", i, cat[i].Number, i+1)
		}
		if cat[i].TitleZH == "" || cat[i].TitleEN == "" || cat[i].Expectation == "" || cat[i].AntiPattern == "" {
			t.Errorf("catalog[%d] has empty metadata field: %+v", i, cat[i])
		}
	}
}

func TestRunUnknownScenario(t *testing.T) {
	if _, err := Run("does-not-exist"); err == nil {
		t.Fatal("expected error for unknown scenario ID, got nil")
	}
}

func TestRunAllSection17Scenarios(t *testing.T) {
	reports, err := RunAll()
	if err != nil {
		t.Fatalf("RunAll() returned error: %v", err)
	}
	if len(reports) != 8 {
		t.Fatalf("expected 8 scenario reports, got %d", len(reports))
	}

	for _, rep := range reports {
		t.Run(rep.ScenarioID, func(t *testing.T) {
			if !rep.Passed {
				t.Errorf("scenario %s (%s) FAILED: %s\nEvidence: %v", rep.ScenarioID, rep.TitleZH, rep.Summary, rep.Evidence)
			}
			if rep.ExpectedOutcome == "" {
				t.Errorf("scenario %s missing ExpectedOutcome", rep.ScenarioID)
			}
			if rep.AntiPatternChecked == "" {
				t.Errorf("scenario %s missing AntiPatternChecked", rep.ScenarioID)
			}
			if len(rep.Steps) == 0 {
				t.Errorf("scenario %s has empty Steps", rep.ScenarioID)
			}
			if len(rep.Evidence) == 0 {
				t.Errorf("scenario %s has empty Evidence", rep.ScenarioID)
			}
			if len(rep.Snapshots) == 0 {
				t.Errorf("scenario %s has empty Snapshots", rep.ScenarioID)
			}
			t.Logf("[%d] %s (%s): PASSED=%v | steps=%d evidence=%d snapshots=%d | %s",
				rep.Number, rep.ScenarioID, rep.TitleZH, rep.Passed,
				len(rep.Steps), len(rep.Evidence), len(rep.Snapshots), rep.Summary)
		})
	}
}
