// Copyright (c) 2015-2026 MinIO, Inc.
//
// This file is part of MinIO Object Storage stack
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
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
)

func TestSTSActionJWTConditionKeys(t *testing.T) {
	testCases := []struct {
		action  string
		key     string
		wantErr bool
	}{
		{"sts:AssumeRoleWithWebIdentity", "jwt:groups", false},
		{"sts:AssumeRoleWithWebIdentity", "jwt:sub", false},
		{"sts:*", "jwt:groups", false},
		{"sts:AssumeRoleWithClientGrants", "jwt:groups", true},
		{"sts:AssumeRole", "jwt:groups", true},
		{"sts:AssumeRoleLDAPIdentity", "jwt:sub", true},
		{"sts:AssumeRoleWithCustomToken", "jwt:sub", true},
		{"sts:AssumeRoleWithClientCertificate", "jwt:sub", true},
	}

	for _, tc := range testCases {
		t.Run(tc.action+"/"+tc.key, func(t *testing.T) {
			doc := `{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":["` + tc.action +
				`"],"Condition":{"ForAllValues:StringNotEquals":{"` + tc.key + `":["team-a"]}}}]}`
			_, err := ParseConfig(strings.NewReader(doc))
			switch {
			case tc.wantErr && err == nil:
				t.Fatal("expected an unsupported condition keys error, got none")
			case tc.wantErr && !strings.Contains(err.Error(), "unsupported condition keys"):
				t.Fatalf("expected an unsupported condition keys error, got %v", err)
			case !tc.wantErr && err != nil:
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}
