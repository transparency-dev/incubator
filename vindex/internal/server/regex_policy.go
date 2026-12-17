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
	"errors"
	"fmt"
	"regexp"
	"regexp/syntax"
	"strings"
)

// ParseRegexPrefixPolicy parses a regex prefix policy into a PrefixPolicy.
//
// The policy is line-oriented text. Blank lines and lines starting with '#' are ignored. Every
// other line is a rule:
//
//	allow <pattern>
//	deny <pattern>
//
// A rule is exactly two fields separated by whitespace, so <pattern> cannot contain whitespace:
// write \x20 for a space. A '#' starts a comment only at the start of a line. Any text after the
// pattern, such as a trailing comment, is an error: read as part of the pattern, it would leave a
// rule that matches no key prefix, and for a deny rule that fails open.
//
// A pattern is an RE2 regular expression (https://golang.org/s/re2syntax) that must match the
// entire prefix: patterns are implicitly anchored at both ends. A prefix is permitted if it
// matches at least one allow rule and no deny rule; rule order is not significant. A policy
// without an allow rule is rejected (use the 'none' policy to disable prefix queries).
//
// RE2 matching runs in time linear in the length of the prefix (at most 1024 bytes), so a policy
// cannot introduce catastrophic backtracking on client-controlled input.
func ParseRegexPrefixPolicy(data []byte) (PrefixPolicy, error) {
	var allow, deny []*regexp.Regexp
	for i, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		lineNum := i + 1

		fields := strings.Fields(line)
		action := fields[0]
		if action != "allow" && action != "deny" {
			return nil, fmt.Errorf("regex prefix policy line %d: unknown rule %q: expected 'allow <pattern>' or 'deny <pattern>'", lineNum, action)
		}
		if len(fields) == 1 {
			return nil, fmt.Errorf("regex prefix policy line %d: %s rule has no pattern", lineNum, action)
		}
		pattern := fields[1]
		if len(fields) > 2 {
			return nil, fmt.Errorf("regex prefix policy line %d: unexpected %q after pattern %q: a pattern cannot contain whitespace (write \\x20 for a space) and a comment must be on its own line", lineNum, fields[2], pattern)
		}
		// Parse the pattern on its own, so that a syntax error quotes what the operator wrote and
		// a pattern such as "a)|(b" cannot close the anchoring group. Anchor the parsed form and
		// not the source text, which can end inside a \Q quotation that would quote the anchor.
		parsed, err := syntax.Parse(pattern, syntax.Perl)
		if err != nil {
			return nil, fmt.Errorf("regex prefix policy line %d: %w", lineNum, err)
		}
		re, err := regexp.Compile(`\A(?:` + parsed.String() + `)\z`)
		if err != nil {
			return nil, fmt.Errorf("regex prefix policy line %d: failed to anchor pattern %q: %w", lineNum, pattern, err)
		}
		if action == "allow" {
			allow = append(allow, re)
		} else {
			deny = append(deny, re)
		}
	}
	if len(allow) == 0 {
		return nil, errors.New("regex prefix policy has no allow rule (use the 'none' policy to disable prefix queries)")
	}

	return func(prefix string) error {
		for _, re := range deny {
			if re.MatchString(prefix) {
				return fmt.Errorf("prefix %q matches a deny rule", prefix)
			}
		}
		for _, re := range allow {
			if re.MatchString(prefix) {
				return nil
			}
		}
		return fmt.Errorf("prefix %q matches no allow rule", prefix)
	}, nil
}
