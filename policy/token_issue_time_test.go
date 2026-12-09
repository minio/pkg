// Copyright (c) 2015-2026 MinIO, Inc.
//
// This file is part of MinIO Object Storage stack
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <http://www.gnu.org/licenses/>.

package policy

import (
	"strings"
	"testing"

	"github.com/minio/pkg/v3/policy/condition"
)

// revokeOlderSessionsDoc has one Deny per service because a statement cannot
// mix action types and a bare "*" action is refused when it carries a
// condition. s3files actions take no Resource.
const revokeOlderSessionsDoc = `{"Version":"2012-10-17","Statement":[
{"Effect":"Deny","Action":["s3:*"],"Resource":["*"],"Condition":{"DateLessThan":{"aws:TokenIssueTime":"2026-12-03T14:00:00Z"}}},
{"Effect":"Deny","Action":["admin:*"],"Resource":["*"],"Condition":{"DateLessThan":{"aws:TokenIssueTime":"2026-12-03T14:00:00Z"}}},
{"Effect":"Deny","Action":["sts:*"],"Resource":["*"],"Condition":{"DateLessThan":{"aws:TokenIssueTime":"2026-12-03T14:00:00Z"}}},
{"Effect":"Deny","Action":["s3tables:*"],"Resource":["*"],"Condition":{"DateLessThan":{"aws:TokenIssueTime":"2026-12-03T14:00:00Z"}}},
{"Effect":"Deny","Action":["s3vectors:*"],"Resource":["*"],"Condition":{"DateLessThan":{"aws:TokenIssueTime":"2026-12-03T14:00:00Z"}}},
{"Effect":"Deny","Action":["memory:*"],"Resource":["*"],"Condition":{"DateLessThan":{"aws:TokenIssueTime":"2026-12-03T14:00:00Z"}}},
{"Effect":"Deny","Action":["kms:*"],"Resource":["*"],"Condition":{"DateLessThan":{"aws:TokenIssueTime":"2026-12-03T14:00:00Z"}}},
{"Effect":"Deny","Action":["s3files:*"],"Condition":{"DateLessThan":{"aws:TokenIssueTime":"2026-12-03T14:00:00Z"}}}
]}`

const allowAllDoc = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["*"],"Resource":["*"]}]}`

// TestTokenIssueTimeRevokeOlderSessions verifies that a Deny with
// DateLessThan on aws:TokenIssueTime ends every session issued before the
// cutoff, across S3, admin, S3 Tables and STS actions, and leaves newer
// sessions and requests without the key untouched.
func TestTokenIssueTimeRevokeOlderSessions(t *testing.T) {
	deny, err := ParseConfig(strings.NewReader(revokeOlderSessionsDoc))
	if err != nil {
		t.Fatalf("the revoke-older-sessions policy must parse: %v", err)
	}
	if err := deny.Validate(); err != nil {
		t.Fatalf("the revoke-older-sessions policy must validate: %v", err)
	}
	allow, err := ParseConfig(strings.NewReader(allowAllDoc))
	if err != nil {
		t.Fatal(err)
	}
	combined := MergePolicies(*allow, *deny)

	actions := []struct {
		name   string
		action Action
	}{
		{"s3", GetObjectAction},
		{"admin", Action(ServerInfoAdminAction)},
		{"s3tables", Action(S3TablesGetTableAction)},
		{"sts", Action(AssumeRoleAction)},
	}
	times := []struct {
		name    string
		issued  []string
		allowed bool
	}{
		{"issued before the cutoff", []string{"2026-12-03T13:59:59Z"}, false},
		{"issued long before the cutoff", []string{"2025-01-01T00:00:00Z"}, false},
		{"issued at the cutoff", []string{"2026-12-03T14:00:00Z"}, true},
		{"issued after the cutoff", []string{"2026-12-03T14:00:01Z"}, true},
		{"issued before the cutoff, other offset", []string{"2026-12-03T08:59:00-05:00"}, false},
		{"key absent", nil, true},
		{"key empty", []string{}, true},
		{"unparsable value", []string{"yesterday"}, true},
	}
	for _, a := range actions {
		for _, tc := range times {
			values := map[string][]string{}
			if tc.issued != nil {
				values[condition.AWSTokenIssueTime.Name()] = tc.issued
			}
			got := combined.IsAllowed(Args{
				AccountName:     "app",
				Action:          a.action,
				BucketName:      "data",
				ObjectName:      "report.csv",
				ConditionValues: values,
			})
			if got != tc.allowed {
				t.Errorf("%s action, %s: allowed=%v, want %v", a.name, tc.name, got, tc.allowed)
			}
		}
	}
}

// TestTokenIssueTimeDateGreaterThan verifies that DateGreaterThan on
// aws:TokenIssueTime grants only sessions issued after the cutoff.
func TestTokenIssueTimeDateGreaterThan(t *testing.T) {
	doc := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject"],"Resource":["arn:aws:s3:::data/*"],"Condition":{"DateGreaterThan":{"aws:TokenIssueTime":"2026-12-03T14:00:00Z"}}}]}`
	p, err := ParseConfig(strings.NewReader(doc))
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		issued  []string
		allowed bool
	}{
		{[]string{"2026-12-03T14:00:01Z"}, true},
		{[]string{"2026-12-03T14:00:00Z"}, false},
		{[]string{"2026-12-03T13:00:00Z"}, false},
		{nil, false},
	}
	for _, tc := range cases {
		values := map[string][]string{}
		if tc.issued != nil {
			values[condition.AWSTokenIssueTime.Name()] = tc.issued
		}
		got := p.IsAllowed(Args{AccountName: "app", Action: GetObjectAction, BucketName: "data", ObjectName: "a", ConditionValues: values})
		if got != tc.allowed {
			t.Errorf("issued %v: allowed=%v, want %v", tc.issued, got, tc.allowed)
		}
	}
}

// TestTokenIssueTimeKeyName verifies the key reads the request value named
// TokenIssueTime.
func TestTokenIssueTimeKeyName(t *testing.T) {
	if got := condition.AWSTokenIssueTime.Name(); got != "TokenIssueTime" {
		t.Errorf("Name() = %q, want TokenIssueTime", got)
	}
}
