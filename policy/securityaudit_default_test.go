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

import "testing"

// admin:ExportIAM returns every user's secret key in plaintext, so the
// read-only audit policy must not carry it.
func TestDefaultPolicySecurityAuditAdminCannotExportIAM(t *testing.T) {
	p, ok := findDefaultPolicy("securityAuditAdmin")
	if !ok {
		t.Fatal("securityAuditAdmin default policy not found")
	}
	if err := p.Validate(); err != nil {
		t.Fatalf("securityAuditAdmin policy invalid: %v", err)
	}
	if p.IsAllowed(Args{AccountName: "auditor", Action: Action(ExportIAMAction)}) {
		t.Error("securityAuditAdmin allows admin:ExportIAM")
	}
	if !p.IsAllowed(Args{AccountName: "auditor", Action: Action(ListUsersAdminAction)}) {
		t.Error("securityAuditAdmin should allow admin:ListUsers")
	}
}
