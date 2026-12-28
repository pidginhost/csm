package checks

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/phar"
	"github.com/pidginhost/csm/internal/phar/phartest"
	"github.com/pidginhost/csm/internal/yara"
)

func TestYARAArchivePartCannotBorrowGlobalEvidence(t *testing.T) {
	encoded, err := os.ReadFile("../attackcorpus/testdata/corpus/archive/gif_phar_polyglot/avatar.gif.b64")
	if err != nil {
		t.Fatal(err)
	}
	data, err := base64.StdEncoding.DecodeString(string(encoded))
	if err != nil {
		t.Fatal(err)
	}
	archive := phartest.Archive{
		Meta:    string(phar.Metadata(data)),
		Members: []phartest.Member{{Name: "example.php", Data: string(yaraScript(t, 4096)), Gzip: true}},
	}.Bytes()
	root, _ := redirectQuarantineForFullScan(t)
	path := filepath.Join(root, "example.phar")
	writeYARATarget(t, path, archive)
	digest := hashBytes(archive)
	whole := acceptedYARAMatch()
	if !testYARAFinding(t, whole, path, archive, digest).RuleMayQuarantine {
		t.Fatal("whole archive did not meet the evidence requirement")
	}
	member := acceptedYARAMatch()
	member.RuleName = "member_rule"
	member.Part = `member "example.php"`
	f := testYARAFinding(t, member, path, archive, digest)
	if !strings.Contains(f.Details, phar.Detail(member.Part)) || f.RuleMayQuarantine {
		t.Error("scheduled member match must name the member and stay for review")
	}
	if _, eligible := (SiteTarget{}).QuarantineFindingFile(f); eligible || !exists(path) {
		t.Fatal("full scan acted on the archive")
	}
	if got := AutoQuarantineFiles(yaraResponseConfig(t), []alert.Finding{f}); len(got) != 0 || !exists(path) {
		t.Fatal("batch acted on the archive")
	}
	if _, severity, act, _ := StrongestYARAMatch([]yara.Match{member}); act || severity != alert.Critical {
		t.Error("realtime member match must stay critical without acting")
	}
	if best, _, act, _ := StrongestYARAMatch([]yara.Match{member, whole}); !act || best.RuleName != whole.RuleName {
		t.Error("member match displaced independent whole-file evidence")
	}
}
