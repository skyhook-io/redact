package corpus

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// flareExcludedRules lists non-credential detector IDs in flare-redact
// (personal data, payment cards, IBAN, phone, network identifiers, national IDs,
// crypto addresses, and contextual person/address/DOB detectors).
var flareExcludedRules = map[string]bool{
	"email":              true,
	"obfuscated_email":   true,
	"credit_card":        true,
	"iban":               true,
	"phone":              true,
	"person_name":        true,
	"street_address":     true,
	"date_of_birth":      true,
	"ipv4":               true,
	"ipv6":               true,
	"mac_address":        true,
	"internal_url":       true,
	"coordinates":        true,
	"eth_address":        true,
	"btc_address":        true,
	"us_ssn":             true,
	"vin":                true,
	"aba_routing":        true,
	"swift_bic":          true,
	"tr_tckn":            true,
	"br_cpf":             true,
	"es_dni":             true,
	"nl_bsn":             true,
	"pl_pesel":           true,
	"de_tax_id":          true,
	"it_codice_fiscale":  true,
	"ca_sin":             true,
	"fr_nir":             true,
	"in_aadhaar":         true,
	"au_tfn":             true,
	"cn_resident_id":     true,
	"jp_my_number":       true,
	"uk_nhs":             true,
	"ro_cnp":             true,
	"se_personnummer":    true,
	"fi_hetu":            true,
	"no_fodselsnummer":   true,
	"be_national_number": true,
	"pt_nif":             true,
	"za_id":              true,
	"mx_curp":            true,
	"cl_rut":             true,
	"ar_cuit":            true,
	"sg_nric":            true,
	"il_teudat_zehut":    true,
	"gr_amka":            true,
	"uk_nino":            true,
}

// flareExcludedPrefixes excludes negative/clean cases belonging to
// non-credential categories in spec/conformance/cases.json.
var flareExcludedPrefixes = []string{
	"email/",
	"obfuscated-email/",
	"encoded/email",
	"encoded/not-an-email",
	"card/",
	"iban/",
	"phone/",
	"network/",
	"id/",
	"crypto/",
	"contextual/",
}

// flareStructuralDetectors are detectors whose finding span includes a prefix
// or suffix (e.g. "password=", "Bearer ", "postgres://user:...@") that
// expected.redact preserves around "***".
var flareStructuralDetectors = map[string]bool{
	"generic_assignment":   true,
	"url_credentials":      true,
	"cookie_header":        true,
	"authorization_scheme": true,
	"bearer_token":         true,
	"basic_auth":           true,
	"azure_storage_key":    true,
}

type flareConformanceFile struct {
	Cases []flareConformanceCase `json:"cases"`
}

type flareConformanceCase struct {
	Name    string          `json:"name"`
	Input   json.RawMessage `json:"input"`
	Options map[string]any  `json:"options"`
	Checks  []string        `json:"checks"`
	Vault   json.RawMessage `json:"vault"`
}

type flareExpectedEntry struct {
	Findings []flareExpectedFinding `json:"findings"`
	Redact   json.RawMessage        `json:"redact"`
}

type flareExpectedFinding struct {
	Detector string `json:"detector"`
	Start    int    `json:"start"`
	End      int    `json:"end"`
	Path     string `json:"path"`
}

func loadFlareRedact(opts Options) (Set, error) {
	const mod = "github.com/flare-collection/flare-redact/sdk/go"
	s := Set{
		Name:             "flare-redact",
		Source:           "flare-redact",
		Module:           mod,
		Version:          modVersion(mod),
		Selection:        "spec/conformance/cases.json + expected.json (default-options text and object cases; excluding PII/network/ID/crypto detectors and custom-option/vault cases)",
		ExcludedByReason: map[string]int{},
	}

	confDir, err := findFlareConformanceDir(opts, mod)
	if err != nil {
		s.Skipped = true
		s.SkipReason = err.Error()
		return s, nil
	}
	s.SourceDir = confDir

	casesRaw, err := os.ReadFile(filepath.Join(confDir, "cases.json"))
	if err != nil {
		return s, err
	}
	expectedRaw, err := os.ReadFile(filepath.Join(confDir, "expected.json"))
	if err != nil {
		return s, err
	}

	var cf flareConformanceFile
	if err := json.Unmarshal(casesRaw, &cf); err != nil {
		return s, fmt.Errorf("parse cases.json: %w", err)
	}
	var expected map[string]flareExpectedEntry
	if err := json.Unmarshal(expectedRaw, &expected); err != nil {
		return s, fmt.Errorf("parse expected.json: %w", err)
	}

	for idx, c := range cf.Cases {
		loc := fmt.Sprintf("spec/conformance/cases.json#%d", idx+1)

		if len(c.Options) > 0 || len(c.Vault) > 0 {
			s.exclude("custom options or vault test")
			continue
		}

		exp, ok := expected[c.Name]
		if !ok {
			s.exclude("missing expected.json entry")
			continue
		}

		// Exclude any case whose findings involve a non-credential detector.
		nonCred := false
		for _, f := range exp.Findings {
			if flareExcludedRules[f.Detector] {
				nonCred = true
				break
			}
		}
		if !nonCred && len(exp.Findings) == 0 {
			for _, pref := range flareExcludedPrefixes {
				if strings.HasPrefix(c.Name, pref) {
					nonCred = true
					break
				}
			}
		}
		if nonCred {
			s.exclude("non-credential rule id")
			continue
		}

		// Determine whether input is a string or a structured object/array.
		var textInput string
		if err := json.Unmarshal(c.Input, &textInput); err == nil {
			var wantText string
			if err := json.Unmarshal(exp.Redact, &wantText); err != nil {
				s.exclude("non-string expected redact output")
				continue
			}
			if len(exp.Findings) == 0 {
				s.Text = append(s.Text, Case{
					ID:       c.Name,
					Source:   "flare-redact",
					RuleID:   flareCaseRuleID(c.Name, exp.Findings),
					Location: loc,
					Text:     textInput,
					Keep:     true,
				})
				s.Imported++
				continue
			}

			spans, ok := flareFindingSpans(textInput, wantText, exp.Findings)
			if !ok || len(spans) == 0 {
				s.exclude("cannot align finding spans")
				continue
			}
			s.Text = append(s.Text, Case{
				ID:       c.Name,
				Source:   "flare-redact",
				RuleID:   flareCaseRuleID(c.Name, exp.Findings),
				Location: loc,
				Text:     textInput,
				Secrets:  spans,
			})
			s.Imported++
			continue
		}

		// Structured object/array case.
		if len(exp.Redact) == 0 {
			s.exclude("missing expected object output")
			continue
		}
		s.Objects = append(s.Objects, ObjectCase{
			ID:       c.Name,
			Source:   "flare-redact",
			RuleID:   flareCaseRuleID(c.Name, exp.Findings),
			Location: loc,
			Input:    c.Input,
			Want:     exp.Redact,
		})
		s.Imported++
	}

	return s, nil
}

func findFlareConformanceDir(opts Options, mod string) (string, error) {
	var candidates []string
	if dir, ok := opts.Sources["flare-redact"]; ok && dir != "" {
		abs, err := filepath.Abs(dir)
		if err != nil {
			return "", err
		}
		candidates = append(candidates,
			filepath.Join(abs, "spec", "conformance"),
			filepath.Join(abs, "conformance"),
			abs,
		)
	}
	if modDir, err := ResolveModuleDir(Options{CompareDir: opts.CompareDir}, "flare-redact", mod); err == nil {
		candidates = append(candidates, filepath.Join(modDir, "..", "..", "spec", "conformance"))
	}
	for _, cand := range candidates {
		if _, err := os.Stat(filepath.Join(cand, "cases.json")); err == nil {
			if _, err := os.Stat(filepath.Join(cand, "expected.json")); err == nil {
				return cand, nil
			}
		}
	}
	return "", fmt.Errorf("spec/conformance/cases.json is not included in the %s module zip; pass -src flare-redact=<clone-dir> to include it", mod)
}

func flareCaseRuleID(name string, findings []flareExpectedFinding) string {
	if len(findings) > 0 && findings[0].Detector != "" {
		return findings[0].Detector
	}
	if slash := strings.IndexByte(name, '/'); slash > 0 {
		return name[:slash]
	}
	return name
}

// flareFindingSpans converts flare-redact's rune-offset findings to byte spans.
// For structural detectors (assignments, URLs, headers, cookies) whose finding
// includes the key/scheme prefix, it narrows the span to the secret portion
// replaced by "***" in wantText.
func flareFindingSpans(input, wantText string, findings []flareExpectedFinding) ([]Span, bool) {
	runeToByte := make([]int, 0, len(input)+1)
	for i := range input {
		runeToByte = append(runeToByte, i)
	}
	runeToByte = append(runeToByte, len(input))

	rawSpans := make([]Span, 0, len(findings))
	hasStructural := false
	for _, f := range findings {
		if f.Start < 0 || f.End <= f.Start || f.End >= len(runeToByte) {
			return nil, false
		}
		rawSpans = append(rawSpans, Span{
			Start: runeToByte[f.Start],
			End:   runeToByte[f.End],
		})
		if flareStructuralDetectors[f.Detector] {
			hasStructural = true
		}
	}

	if !hasStructural {
		return mergeSpans(len(input), rawSpans), true
	}

	// Narrow each structural finding by aligning input[sp.Start:sp.End] against
	// the corresponding slice of wantText around "***".
	narrowed := make([]Span, 0, len(rawSpans))
	wantCursor := 0
	for i, sp := range rawSpans {
		f := findings[i]
		if !flareStructuralDetectors[f.Detector] {
			narrowed = append(narrowed, sp)
			continue
		}
		seg := input[sp.Start:sp.End]
		// Find where this finding starts in wantText by skipping the unchanged gap before it.
		gapStart := 0
		if i > 0 {
			gapStart = rawSpans[i-1].End
		}
		gap := input[gapStart:sp.Start]
		if gap != "" {
			if idx := strings.Index(wantText[wantCursor:], gap); idx >= 0 {
				wantCursor += idx + len(gap)
			}
		}
		starIdx := strings.Index(wantText[wantCursor:], "***")
		if starIdx < 0 {
			narrowed = append(narrowed, sp)
			continue
		}
		prefix := wantText[wantCursor : wantCursor+starIdx]
		// Determine suffix after "***" up to the next gap or end of wantText.
		afterStar := wantCursor + starIdx + 3
		nextGap := ""
		if i+1 < len(rawSpans) {
			nextGap = input[sp.End:rawSpans[i+1].Start]
		} else {
			nextGap = input[sp.End:]
		}
		wantEnd := len(wantText)
		if nextGap != "" {
			if idx := strings.Index(wantText[afterStar:], nextGap); idx >= 0 {
				wantEnd = afterStar + idx
			}
		}
		suffix := wantText[afterStar:wantEnd]
		wantCursor = wantEnd

		if strings.HasPrefix(seg, prefix) && strings.HasSuffix(seg[len(prefix):], suffix) {
			sStart := sp.Start + len(prefix)
			sEnd := sp.End - len(suffix)
			if sEnd > sStart {
				narrowed = append(narrowed, Span{Start: sStart, End: sEnd})
				continue
			}
		}
		narrowed = append(narrowed, sp)
	}
	return mergeSpans(len(input), narrowed), true
}
