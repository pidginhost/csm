package mime

import (
	"encoding/base64"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseSinglePart(t *testing.T) {
	hPath := filepath.Join("testdata", "simple-H")
	dPath := filepath.Join("testdata", "simple-D")

	result, err := ParseSpoolMessage(hPath, dPath, DefaultLimits())
	if err != nil {
		t.Fatalf("ParseSpoolMessage failed: %v", err)
	}
	defer result.Close()

	if result.From != "sender@example.com" {
		t.Errorf("From = %q, want %q", result.From, "sender@example.com")
	}
	if result.Subject != "Test message" {
		t.Errorf("Subject = %q, want %q", result.Subject, "Test message")
	}
	if len(result.To) != 1 || result.To[0] != "user@domain.com" {
		t.Errorf("To = %v, want [user@domain.com]", result.To)
	}
	// Single text/plain body - no extractable attachments
	if len(result.Parts) != 0 {
		t.Errorf("Parts = %d, want 0 for text-only email", len(result.Parts))
	}
	if result.Partial {
		t.Error("Partial should be false for simple email")
	}
}

func TestParseMultipartWithAttachment(t *testing.T) {
	hPath := filepath.Join("testdata", "multipart-H")
	dPath := filepath.Join("testdata", "multipart-D")

	result, err := ParseSpoolMessage(hPath, dPath, DefaultLimits())
	if err != nil {
		t.Fatalf("ParseSpoolMessage failed: %v", err)
	}
	defer result.Close()

	if result.From != "sender@external.com" {
		t.Errorf("From = %q, want %q", result.From, "sender@external.com")
	}
	if result.Direction != "inbound" {
		t.Errorf("Direction = %q, want %q", result.Direction, "inbound")
	}
	if len(result.Parts) != 1 {
		t.Fatalf("Parts = %d, want 1", len(result.Parts))
	}

	part := result.Parts[0]
	if part.Filename != "test.exe" {
		t.Errorf("Filename = %q, want %q", part.Filename, "test.exe")
	}
	if part.Size == 0 {
		t.Error("Size should be > 0 for decoded base64 attachment")
	}

	// Verify temp file exists and has content
	data, err := os.ReadFile(part.TempPath)
	if err != nil {
		t.Fatalf("reading temp file: %v", err)
	}
	if len(data) == 0 {
		t.Error("temp file should have decoded content")
	}
}

func TestParseMultipartUsesConfiguredTempDir(t *testing.T) {
	hPath := filepath.Join("testdata", "multipart-H")
	dPath := filepath.Join("testdata", "multipart-D")
	tempDir := t.TempDir()
	limits := DefaultLimits()
	limits.TempDir = tempDir

	result, err := ParseSpoolMessage(hPath, dPath, limits)
	if err != nil {
		t.Fatalf("ParseSpoolMessage failed: %v", err)
	}
	defer result.Close()

	if len(result.Parts) != 1 {
		t.Fatalf("Parts = %d, want 1", len(result.Parts))
	}
	if got := filepath.Dir(result.Parts[0].TempPath); got != tempDir {
		t.Fatalf("TempPath dir = %q, want %q", got, tempDir)
	}
}

func TestParseMultipartTempDirFailureMarksPartial(t *testing.T) {
	hPath := filepath.Join("testdata", "multipart-H")
	dPath := filepath.Join("testdata", "multipart-D")
	limits := DefaultLimits()
	limits.TempDir = filepath.Join(t.TempDir(), "missing")

	result, err := ParseSpoolMessage(hPath, dPath, limits)
	if err != nil {
		t.Fatalf("ParseSpoolMessage failed: %v", err)
	}
	defer result.Close()

	if !result.Partial {
		t.Fatal("Partial = false, want true")
	}
	if result.PartialReason != "could not stage attachment for scanning" {
		t.Fatalf("PartialReason = %q", result.PartialReason)
	}
	if len(result.Parts) != 0 {
		t.Fatalf("Parts = %d, want 0", len(result.Parts))
	}
}

func TestParseLimitEnforcement(t *testing.T) {
	hPath := filepath.Join("testdata", "multipart-H")
	dPath := filepath.Join("testdata", "multipart-D")

	tiny := Limits{
		MaxAttachmentSize: 5, // 5 bytes - the base64-decoded exe will exceed this
		MaxArchiveDepth:   1,
		MaxArchiveFiles:   50,
		MaxExtractionSize: 100 * 1024 * 1024,
	}

	result, err := ParseSpoolMessage(hPath, dPath, tiny)
	if err != nil {
		t.Fatalf("ParseSpoolMessage failed: %v", err)
	}
	defer result.Close()

	if len(result.Parts) != 0 {
		t.Errorf("Parts = %d, want 0 (attachment should be skipped)", len(result.Parts))
	}
	if !result.Partial {
		t.Error("Partial should be true when attachment exceeds limit")
	}
}

func TestParseOutboundDirection(t *testing.T) {
	hPath := filepath.Join("testdata", "simple-H")
	dPath := filepath.Join("testdata", "simple-D")

	result, err := ParseSpoolMessage(hPath, dPath, DefaultLimits())
	if err != nil {
		t.Fatalf("ParseSpoolMessage failed: %v", err)
	}
	defer result.Close()

	// simple-H has no Received header, so outbound
	if result.Direction != "outbound" {
		t.Errorf("Direction = %q, want %q", result.Direction, "outbound")
	}
}

func TestParseSinglePartAttachment(t *testing.T) {
	hPath := filepath.Join("testdata", "singlepart-H")
	dPath := filepath.Join("testdata", "singlepart-D")

	result, err := ParseSpoolMessage(hPath, dPath, DefaultLimits())
	if err != nil {
		t.Fatalf("ParseSpoolMessage failed: %v", err)
	}
	defer result.Close()

	// Single application/pdf - should be extracted as an attachment
	if len(result.Parts) != 1 {
		t.Fatalf("Parts = %d, want 1 for single-part PDF", len(result.Parts))
	}
	if result.Parts[0].ContentType != "application/pdf" {
		t.Errorf("ContentType = %q, want %q", result.Parts[0].ContentType, "application/pdf")
	}
	if result.Parts[0].Filename != "report.pdf" {
		t.Errorf("Filename = %q, want %q", result.Parts[0].Filename, "report.pdf")
	}
	if result.Parts[0].Size == 0 {
		t.Error("Size should be > 0 for decoded base64 content")
	}

	// MAIL-04: the -D message-id marker line must be stripped before decode,
	// otherwise the base64 payload is prefixed with "singlepart-D\n" and either
	// fails to decode or produces garbage. Assert the exact decoded bytes.
	data, err := os.ReadFile(result.Parts[0].TempPath)
	if err != nil {
		t.Fatalf("reading staged part: %v", err)
	}
	const wantPDF = "%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\n"
	if string(data) != wantPDF {
		t.Errorf("decoded single-part content = %q, want %q", data, wantPDF)
	}
}

// MAIL-01: real Exim -H files prefix every RFC header with a decimal byte
// count and a flag character (e.g. "048F From: ..."). A parser that only
// recognizes bare "From:"/"Content-Type:" lines never enters its header
// section, returns empty headers, and reports zero attachments -- the email-AV
// pipeline goes inert against real mail. This asserts the length+flag prefix is
// understood using the real-format golden fixtures.
func TestParseEximRealHeaderFormatDetected(t *testing.T) {
	result, err := ParseSpoolMessage(
		filepath.Join("testdata", "multipart-H"),
		filepath.Join("testdata", "multipart-D"),
		DefaultLimits(),
	)
	if err != nil {
		t.Fatalf("ParseSpoolMessage failed: %v", err)
	}
	defer result.Close()

	if result.From != "sender@external.com" {
		t.Errorf("From = %q, want sender@external.com (length+flag prefix not parsed)", result.From)
	}
	if result.Subject != "Document attached" {
		t.Errorf("Subject = %q, want 'Document attached'", result.Subject)
	}
	if len(result.To) != 1 || result.To[0] != "user@domain.com" {
		t.Errorf("To = %v, want [user@domain.com]", result.To)
	}
	if result.Direction != "inbound" {
		t.Errorf("Direction = %q, want inbound (Received header not parsed)", result.Direction)
	}
	// Content-Type must be parsed from the prefixed header so the multipart
	// attachment is extracted.
	if len(result.Parts) != 1 || result.Parts[0].Filename != "test.exe" {
		t.Fatalf("Parts = %+v, want one test.exe attachment", result.Parts)
	}
}

func TestParseEximHeaderDataReconstructsFoldedAndDeletedHeaders(t *testing.T) {
	data := []byte("id-H\nuser 100 100\n<user@example.com>\n0 0\n-local\n1\nrcpt@example.com\n\n" +
		eximStoredHeader('F', "From: Long Name\n\t<sender@example.com>\n") +
		eximStoredHeader('*', "Content-Type: text/plain;\n\tbad: deleted\n") +
		eximStoredHeader(' ', "Content-Type: multipart/mixed;\n\tboundary=\"B:1\"\n") +
		eximStoredHeader(' ', "Subject: first line\n\tsecond: still subject\n"))

	env, hdrs := parseEximHeaderData(data)
	if env.from != "Long Name <sender@example.com>" {
		t.Errorf("From = %q, want folded sender address", env.from)
	}
	if env.subject != "first line second: still subject" {
		t.Errorf("Subject = %q, want folded continuation with colon preserved", env.subject)
	}
	if got := hdrs.Get("Content-Type"); got != `multipart/mixed; boundary="B:1"` {
		t.Errorf("Content-Type = %q, want live folded header with colon in continuation", got)
	}
	if strings.Contains(hdrs.Get("Content-Type"), "deleted") {
		t.Fatalf("deleted Content-Type leaked into reconstructed headers: %q", hdrs.Get("Content-Type"))
	}
}

func TestParseEximHeaderDataSkipsOrphanContinuations(t *testing.T) {
	data := []byte("id-H\nuser 100 100\n<user@example.com>\n0 0\n-local\n1\nrcpt@example.com\n\n" +
		eximStoredHeader(' ', "Malformed without colon\n\tpoison: continuation\n") +
		eximStoredHeader('*', "Deleted without colon\n\tdeleted: continuation\n") +
		eximStoredHeader(' ', "Content-Type: multipart/mixed;\n\tboundary=\"B:1\"\n") +
		eximStoredHeader(' ', "Subject: live\n"))

	env, hdrs := parseEximHeaderData(data)
	if got := hdrs.Get("Content-Type"); got != `multipart/mixed; boundary="B:1"` {
		t.Errorf("Content-Type = %q, want live folded header after malformed records", got)
	}
	if env.subject != "live" {
		t.Errorf("Subject = %q, want live", env.subject)
	}
	for _, values := range hdrs {
		for _, value := range values {
			if strings.Contains(value, "poison") || strings.Contains(value, "deleted") {
				t.Fatalf("orphan continuation leaked into parsed headers: %q", value)
			}
		}
	}
}

func TestParseEximHeaderDataSkipsInvalidHeaderNameAndFolds(t *testing.T) {
	data := []byte("id-H\nuser 100 100\n<user@example.com>\n0 0\n-local\n1\nrcpt@example.com\n\n" +
		eximStoredHeader(' ', "Bad Header: malformed\n\tpoison: continuation\n") +
		eximStoredHeader(' ', "Content-Type: multipart/mixed;\n\tboundary=\"B:1\"\n") +
		eximStoredHeader(' ', "Subject: live\n"))

	env, hdrs := parseEximHeaderData(data)
	if got := hdrs.Get("Content-Type"); got != `multipart/mixed; boundary="B:1"` {
		t.Errorf("Content-Type = %q, want live folded header after invalid header name", got)
	}
	if env.subject != "live" {
		t.Errorf("Subject = %q, want live", env.subject)
	}
	for _, values := range hdrs {
		for _, value := range values {
			if strings.Contains(value, "poison") {
				t.Fatalf("invalid header continuation leaked into parsed headers: %q", value)
			}
		}
	}
}

func TestParseEximHeaderDataReconstructsMultiDigitFoldedHeader(t *testing.T) {
	longLine := strings.Repeat("x", 1000)
	subjectStored := "Subject: " + longLine + "\n\ttrail: still subject\n"
	record := eximStoredHeader(' ', subjectStored)
	if len(subjectStored) < 1000 || !strings.HasPrefix(record, fmt.Sprintf("%d", len(subjectStored))) {
		t.Fatalf("test setup: expected multi-digit prefix, got %q", record[:8])
	}
	data := []byte("id-H\nuser 100 100\n<user@example.com>\n0 0\n-local\n1\nrcpt@example.com\n\n" + record)

	env, hdrs := parseEximHeaderData(data)
	want := longLine + " trail: still subject"
	if env.subject != want {
		t.Errorf("Subject length = %d, want %d after unfolding multi-digit prefix", len(env.subject), len(want))
	}
	if hdrs.Get("Subject") != want {
		t.Errorf("MIME Subject length = %d, want %d", len(hdrs.Get("Subject")), len(want))
	}
}

// eximVariable is an ACL variable as Exim stores it: its length on the option
// line and the value, which can hold any text, below it.
func eximVariable(option, value string) string {
	return fmt.Sprintf("%s _report %d\n%s\n", option, len(value), value)
}

func TestParseEximHeaderDataIncompleteVariable(t *testing.T) {
	for _, length := range []string{"500", fmt.Sprint(math.MaxInt), "9999999999999999999999999999"} {
		data := "id-H\nuser 100 100\n<>\n0 0\n-aclm _x " + length + "\n\n" + eximStoredHeader(' ', "Subject: variable\n")
		env, hdrs := parseEximHeaderData([]byte(data))
		if !env.incomplete || len(hdrs) != 0 {
			t.Errorf("length %s: incomplete = %v, headers = %v, want an incomplete envelope only", length, env.incomplete, hdrs)
		}
	}
}

func TestParseEximHeaderDataSkipsVariableText(t *testing.T) {
	const forged = "012  Subject: forged\n026  Content-Type: text/plain\n"
	for name, options := range map[string]string{
		"none":             "",
		"empty line":       eximVariable("-aclm", "spam report\n\n"+forged),
		"tainted":          eximVariable("--aclc", "\n"+forged),
		"quoted tainted":   eximVariable("--(smtp)aclm", "\n"+forged),
		"line ends":        eximVariable("-aclm", "a\r\n\r\n"+forged),
		"option in a text": eximVariable("-aclm", "-aclm _x 900\n\n"+forged),
		"empty value":      eximVariable("-aclm", ""),
		"two":              eximVariable("-aclm", "\n"+forged) + eximVariable("-aclc", "\n\n"),
	} {
		t.Run(name, func(t *testing.T) {
			env, hdrs := parseEximHeaderData([]byte("id-H\nuser 100 100\n<user@example.com>\n0 0\n" + options + "-local\n1\nrcpt@example.com\n\n" +
				eximStoredHeader(' ', "Subject: real\n") +
				eximStoredHeader(' ', "Content-Type: multipart/mixed; boundary=b\n")))
			if env.incomplete || env.subject != "real" {
				t.Errorf("incomplete = %v, Subject = %q, want the subject of the message", env.incomplete, env.subject)
			}
			if got := hdrs.Values("Content-Type"); len(got) != 1 || got[0] != "multipart/mixed; boundary=b" {
				t.Errorf("Content-Type = %q, want the one of the message", got)
			}
		})
	}
}

// An empty line in the text of a part, or in a variable of the envelope, ends
// neither the part nor the envelope.
func TestParseSpoolMessageKeepsPartsWithEmptyLines(t *testing.T) {
	const body = "--b\r\nContent-Type: text/plain\r\n\r\nHello\r\n\r\nWorld\r\n" +
		"--b\r\nContent-Type: application/octet-stream; name=a.bin\r\n\r\none\r\n\r\ntwo\r\n--b--\r\n"
	for name, variable := range map[string]string{
		"ordinary message": "",
		"variable":         eximVariable("-aclm", "\n026  Content-Type: text/plain\n"),
	} {
		t.Run(name, func(t *testing.T) {
			hPath, dPath := buildEximSpool(t, "multipart/mixed; boundary=b", body)
			header, err := os.ReadFile(hPath)
			if err != nil {
				t.Fatal(err)
			}
			const option = "-body_linecount 1\n"
			if !strings.Contains(string(header), option) {
				t.Fatal("test setup: no option line")
			}
			if writeErr := os.WriteFile(hPath, []byte(strings.Replace(string(header), option, variable+option, 1)), 0600); writeErr != nil {
				t.Fatal(writeErr)
			}
			result, err := ParseSpoolMessage(hPath, dPath, DefaultLimits())
			if err != nil {
				t.Fatal(err)
			}
			defer result.Close()
			if result.Partial || result.Subject != "archive test" || len(result.Parts) != 1 {
				t.Fatalf("result = %+v, want one attachment", result)
			}
			part := result.Parts[0]
			data, err := io.ReadAll(io.NewSectionReader(part.File, 0, part.Size))
			if err != nil || part.Filename != "a.bin" || string(data) != "one\r\n\r\ntwo" {
				t.Errorf("%s = %q, err = %v", part.Filename, data, err)
			}
		})
	}
}

func eximStoredHeader(flag byte, storedHeader string) string {
	return fmt.Sprintf("%d%c %s", len(storedHeader), flag, storedHeader)
}

func TestParseSinglePartTempDirFailureMarksPartial(t *testing.T) {
	hPath := filepath.Join("testdata", "singlepart-H")
	dPath := filepath.Join("testdata", "singlepart-D")
	limits := DefaultLimits()
	limits.TempDir = filepath.Join(t.TempDir(), "missing")

	result, err := ParseSpoolMessage(hPath, dPath, limits)
	if err != nil {
		t.Fatalf("ParseSpoolMessage failed: %v", err)
	}
	defer result.Close()

	if !result.Partial {
		t.Fatal("Partial = false, want true")
	}
	if result.PartialReason != "could not stage single-part attachment for scanning" {
		t.Fatalf("PartialReason = %q", result.PartialReason)
	}
	if len(result.Parts) != 0 {
		t.Fatalf("Parts = %d, want 0", len(result.Parts))
	}
}

func TestParseSinglePartTextNotExtracted(t *testing.T) {
	hPath := filepath.Join("testdata", "simple-H")
	dPath := filepath.Join("testdata", "simple-D")

	result, err := ParseSpoolMessage(hPath, dPath, DefaultLimits())
	if err != nil {
		t.Fatalf("ParseSpoolMessage failed: %v", err)
	}
	defer result.Close()

	// text/plain body should NOT be extracted as an attachment
	if len(result.Parts) != 0 {
		t.Errorf("Parts = %d, want 0 for text/plain body", len(result.Parts))
	}
}

func TestParseSpoolMessageCapsLargeBodyRead(t *testing.T) {
	dir := t.TempDir()
	hPath := filepath.Join(dir, "large-H")
	dPath := filepath.Join(dir, "large-D")

	header := "large-H\ncpuser 1000 1000\n<test@example.com>\n0 0\n-local\n1\nuser@example.com\n\n" +
		eximHdr(' ', `Content-Type: application/octet-stream; name="huge.bin"`) +
		eximHdr(' ', "Content-Transfer-Encoding: base64")
	if err := os.WriteFile(hPath, []byte(header), 0600); err != nil {
		t.Fatal(err)
	}

	payload := strings.Repeat("A", 1024)
	body := base64.StdEncoding.EncodeToString([]byte(payload))
	body = strings.Repeat(body, 4096)
	if err := os.WriteFile(dPath, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}

	limits := Limits{
		MaxAttachmentSize: 1024,
		MaxArchiveDepth:   1,
		MaxArchiveFiles:   10,
		MaxExtractionSize: 2048,
	}

	result, err := ParseSpoolMessage(hPath, dPath, limits)
	if err != nil {
		t.Fatalf("ParseSpoolMessage failed: %v", err)
	}
	defer result.Close()
	if !result.Partial {
		t.Fatal("expected parser to mark oversized body as partial")
	}
	if len(result.Parts) != 0 {
		t.Fatalf("Parts = %d, want 0 for oversized body budget", len(result.Parts))
	}
}
