// Copyright 2026 The Transparency Authors. All Rights Reserved.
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

package server

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/transparency-dev/incubator/vindex/internal/mpt"
)

func TestParseRegexPrefixPolicy_Errors(t *testing.T) {
	for _, tc := range []struct {
		name    string
		policy  string
		wantSub string
	}{
		{"empty", "", "has no allow rule"},
		{"only_comments_and_blank_lines", "# nothing here\n\n   \n", "has no allow rule"},
		{"only_deny_rules", "deny a\n", "has no allow rule"},
		{"unknown_rule", "allow a\npermit b\n", "line 2: unknown rule \"permit\""},
		{"bare_pattern", "[0-9a-f]+\n", "line 1: unknown rule"},
		{"rule_is_case_sensitive", "Allow a\n", "line 1: unknown rule \"Allow\""},
		{"allow_without_pattern", "allow\n", "line 1: allow rule has no pattern"},
		{"deny_without_pattern", "allow a\n\ndeny   \n", "line 3: deny rule has no pattern"},
		{"trailing_comment", "allow a\ndeny b # system\n", "line 2: unexpected \"#\" after pattern \"b\""},
		{"trailing_comment_without_space_after_hash", "allow a #note\n", "line 1: unexpected \"#note\" after pattern \"a\""},
		{"whitespace_in_pattern", "allow a b\n", "line 1: unexpected \"b\" after pattern \"a\""},
		{"tab_in_pattern", "allow a\tb\n", "line 1: unexpected \"b\" after pattern \"a\""},
		{"invalid_regex_names_line_and_pattern", "allow a\n# comment\nallow [0-9\n", "line 3: error parsing regexp: missing closing ]: `[0-9`"},
		{"unbalanced_group_cannot_escape_anchoring", "allow a)|(b\n", "line 1: error parsing regexp"},
		{"non_re2_syntax", "allow (?=a)b\n", "line 1: error parsing regexp"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pol, err := ParseRegexPrefixPolicy([]byte(tc.policy))
			if err == nil {
				t.Fatalf("ParseRegexPrefixPolicy succeeded, want error containing %q", tc.wantSub)
			}
			if pol != nil {
				t.Errorf("ParseRegexPrefixPolicy returned a non-nil policy alongside error %v", err)
			}
			if !strings.Contains(err.Error(), tc.wantSub) {
				t.Errorf("ParseRegexPrefixPolicy error = %q, want substring %q", err, tc.wantSub)
			}
		})
	}

	// The 'regex' policy cannot be built from its name alone.
	if _, err := ParsePrefixPolicy("regex"); err == nil || !strings.Contains(err.Error(), "requires policy rules") {
		t.Errorf("ParsePrefixPolicy(regex) error = %v, want 'requires policy rules'", err)
	}
}

func TestParseRegexPrefixPolicy_Matching(t *testing.T) {
	for _, tc := range []struct {
		name   string
		policy string
		allow  []string
		reject []string
	}{
		{
			name:   "patterns_are_anchored_at_both_ends",
			policy: "allow ab\n",
			allow:  []string{"ab"},
			reject: []string{"a", "abc", "xab", "xabx", "ab\n"},
		},
		{
			name:   "alternation_is_anchored_as_a_whole",
			policy: "allow a|b\n",
			allow:  []string{"a", "b"},
			reject: []string{"ab", "xa", "bx"},
		},
		{
			name:   "explicit_anchors_are_harmless",
			policy: "allow ^ab$\n",
			allow:  []string{"ab"},
			reject: []string{"abc", "xab"},
		},
		{
			name:   "multiline_flag_does_not_relax_anchoring",
			policy: "allow (?m)^ab$\n",
			allow:  []string{"ab"},
			reject: []string{"ab\ncd", "cd\nab", "cd\nab\nef", "abc"},
		},
		{
			name:   "any_allow_rule_suffices",
			policy: "allow [0-9]+\\.\nallow [a-z]+\\.\n",
			allow:  []string{"123.", "abc."},
			reject: []string{"123", "abc", "a1.", "."},
		},
		{
			name:   "deny_overrides_allow_when_listed_first",
			policy: "deny admin\\..*\nallow [a-z]+\\..*\n",
			allow:  []string{"user.", "user.alice", "administrator."},
			reject: []string{"admin.", "admin.root"},
		},
		{
			name:   "deny_overrides_allow_when_listed_last",
			policy: "allow [a-z]+\\..*\ndeny admin\\..*\n",
			allow:  []string{"user.", "user.alice", "administrator."},
			reject: []string{"admin.", "admin.root"},
		},
		{
			name:   "deny_without_matching_allow_still_rejects",
			policy: "allow a\ndeny b\n",
			allow:  []string{"a"},
			reject: []string{"b", "c"},
		},
		{
			name:   "comments_blank_lines_crlf_and_tabs",
			policy: "# leading comment\r\n\r\n  allow\t[0-9a-f]{4}:  \r\n\t# indented comment\r\ndeny\t  dead:\r\n",
			allow:  []string{"beef:", "0000:"},
			reject: []string{"dead:", "beef", "BEEF:", "beef:1"},
		},
		{
			// A '#' is a comment only at the start of a line, and \x20 is a space.
			name:   "hash_and_escaped_space_in_pattern",
			policy: "allow a\\x20b#c\nallow x#y\n",
			allow:  []string{"a b#c", "x#y"},
			reject: []string{"a", "ab#c", "a b", "x"},
		},
		{
			name:   "inline_flags_apply_to_the_pattern",
			policy: "allow (?i)ab\n",
			allow:  []string{"ab", "AB", "aB"},
			reject: []string{"abc"},
		},
		{
			name:   "inline_flags_keep_their_scope",
			policy: "allow a(?i)b|c\n",
			allow:  []string{"ab", "aB", "c", "C"},
			reject: []string{"Ab", "AB", "abc", "b"},
		},
		{
			name:   "quotation_is_literal",
			policy: "allow \\Qa.b\\E:\n",
			allow:  []string{"a.b:"},
			reject: []string{"axb:", "a.b", "a.b:c"},
		},
		{
			name:   "unterminated_quotation_does_not_quote_the_anchor",
			policy: "allow \\Qa.b\n",
			allow:  []string{"a.b"},
			reject: []string{"axb", "a.bc", "xa.b", "a.b)", "a.b)\\z"},
		},
		{
			name:   "quoted_parentheses_cannot_escape_anchoring",
			policy: "allow a\\Q)|(b\n",
			allow:  []string{"a)|(b"},
			reject: []string{"a", "b", "a)", "(b", "xa", "bx"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pol, err := ParseRegexPrefixPolicy([]byte(tc.policy))
			if err != nil {
				t.Fatalf("ParseRegexPrefixPolicy failed: %v", err)
			}
			for _, prefix := range tc.allow {
				if err := pol(prefix); err != nil {
					t.Errorf("policy rejected %q: %v", prefix, err)
				}
			}
			for _, prefix := range tc.reject {
				if err := pol(prefix); err == nil {
					t.Errorf("policy permitted %q, want rejection", prefix)
				}
			}
		})
	}
}

func TestReadServer_HandleKeys_RegexPrefixPolicy(t *testing.T) {
	// Keys are '<a>:<b>' or '<a>:<b>:<c>' with 8-hex-digit components. The policy permits listing
	// everything under one or two complete components, except under the component 'deadbeef'.
	pol, err := ParseRegexPrefixPolicy([]byte(`
# One complete component, or two.
allow [0-9a-f]{8}:
allow [0-9a-f]{8}:[0-9a-f]{8}:

# ...but 'deadbeef:' alone would enumerate too much.
deny deadbeef:
`))
	if err != nil {
		t.Fatalf("ParseRegexPrefixPolicy failed: %v", err)
	}

	srv, db, _, pub := setupEnv(t, 100, Config{PrefixPolicy: pol})
	seedIndex(t, db, pub, 500, map[string][]uint64{
		"0a0b0c0d:11111111":          {0, 5},
		"0a0b0c0d:22222222":          {10},
		"deadbeef:33333333:44444444": {20},
		"deadbeef:33333333:55555555": {30},
		"deadbeef:66666666:44444444": {40},
	})
	h := srv.Handler()

	for _, tc := range []struct {
		prefix   string
		wantKeys []string
	}{
		{"0a0b0c0d:", []string{"0a0b0c0d:11111111", "0a0b0c0d:22222222"}},
		{"deadbeef:33333333:", []string{"deadbeef:33333333:44444444", "deadbeef:33333333:55555555"}},
		{"ffffffff:", nil},
	} {
		w := doReq(t, h, http.MethodGet, "/keys?prefix="+tc.prefix, http.StatusOK)
		keysSec, bindSec := splitAndVerifyKeysWire(t, w.Body.Bytes())
		var gotKeys []string
		for _, m := range keysSec.Matches {
			gotKeys = append(gotKeys, m.Key)
		}
		if !slices.Equal(gotKeys, tc.wantKeys) {
			t.Errorf("prefix %q matches = %v, want %v", tc.prefix, gotKeys, tc.wantKeys)
		}
		if err := mpt.VerifyPrefix(bindSec.MPTRoot, []byte(tc.prefix), keysSec.Matches, keysSec.MPTProof); err != nil {
			t.Errorf("VerifyPrefix(%q) failed: %v", tc.prefix, err)
		}
	}

	for _, tc := range []struct {
		prefix  string
		wantSub string
	}{
		{"deadbeef:", "matches a deny rule"},
		{"0a0b", "matches no allow rule"},
		{"0a0b0c0d", "matches no allow rule"},
		{"0a0b0c0d:1", "matches no allow rule"},
		{"0A0B0C0D:", "matches no allow rule"},
		{"0a0b0c0d:11111111:22222222:", "matches no allow rule"},
		{"x0a0b0c0d:", "matches no allow rule"},
	} {
		w := doReq(t, h, http.MethodGet, "/keys?prefix="+tc.prefix, http.StatusBadRequest)
		body := w.Body.String()
		if !strings.Contains(body, "prefix rejected by policy") || !strings.Contains(body, tc.wantSub) {
			t.Errorf("prefix %q rejection body = %q, want 'prefix rejected by policy' and %q", tc.prefix, body, tc.wantSub)
		}
	}

	// The policy governs prefix queries only: exact key lookups are always served.
	w := doReq(t, h, http.MethodGet, "/keys?key=deadbeef:33333333:44444444", http.StatusOK)
	if keysSec, _ := splitAndVerifyKeysWire(t, w.Body.Bytes()); len(keysSec.Matches) != 1 {
		t.Errorf("exact lookup returned %d matches, want 1", len(keysSec.Matches))
	}
	doReq(t, h, http.MethodGet, "/keys?key=deadbeef:", http.StatusOK)
}
