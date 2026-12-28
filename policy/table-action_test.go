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
	"testing"

	"github.com/minio/pkg/v3/policy/condition"
)

func TestTableActionIsValid(t *testing.T) {
	testCases := []struct {
		action         TableAction
		expectedResult bool
	}{
		{S3TablesCreateFunctionAction, true},
		{S3TablesDeleteFunctionAction, true},
		{S3TablesGetFunctionAction, true},
		{S3TablesRenameFunctionAction, true},
		{S3TablesUpdateFunctionAction, true},
		{S3TablesListFunctionsAction, true},
		{S3TablesRegisterFunctionAction, true},
		{S3TablesGetViewAction, true},
		{AllS3TablesActions, true},
		{TableAction("s3tables:FooFunction"), false},
	}

	for i, testCase := range testCases {
		if result := testCase.action.IsValid(); result != testCase.expectedResult {
			t.Fatalf("case %v: action %v: expected: %v, got: %v", i+1, testCase.action, testCase.expectedResult, result)
		}
	}
}

func TestTableActionConditionKeys(t *testing.T) {
	functionNameKey := condition.S3TablesFunctionName.ToKey()
	namespaceKey := condition.S3TablesNamespace.ToKey()
	registerLocationKey := condition.S3TablesRegisterLocation.ToKey()

	testCases := []struct {
		action              TableAction
		expectedKeys        []condition.Key
		unexpectedKeys      []condition.Key
		expectedDescription string
	}{
		{S3TablesCreateFunctionAction, []condition.Key{namespaceKey, functionNameKey}, nil, "create carries namespace and function name"},
		{S3TablesDeleteFunctionAction, []condition.Key{namespaceKey, functionNameKey}, nil, "delete carries namespace and function name"},
		{S3TablesGetFunctionAction, []condition.Key{namespaceKey, functionNameKey}, nil, "get carries namespace and function name"},
		{S3TablesRenameFunctionAction, []condition.Key{namespaceKey, functionNameKey}, nil, "rename carries namespace and function name"},
		{S3TablesUpdateFunctionAction, []condition.Key{namespaceKey, functionNameKey}, nil, "update carries namespace and function name"},
		{S3TablesRegisterFunctionAction, []condition.Key{namespaceKey, functionNameKey, registerLocationKey}, nil, "register also carries the register location"},
		{S3TablesListFunctionsAction, []condition.Key{namespaceKey}, []condition.Key{functionNameKey}, "list is namespace-scoped, not function-scoped"},
		{AllS3TablesActions, []condition.Key{functionNameKey}, nil, "the wildcard action supports the function name key"},
	}

	for i, testCase := range testCases {
		keySet, ok := tableActionConditionKeyMap[Action(testCase.action)]
		if !ok {
			t.Fatalf("case %v: action %v: no condition key set registered", i+1, testCase.action)
		}
		for _, key := range testCase.expectedKeys {
			if !keySet.Match(key) {
				t.Fatalf("case %v (%v): action %v: expected key %v in condition key set",
					i+1, testCase.expectedDescription, testCase.action, key)
			}
		}
		for _, key := range testCase.unexpectedKeys {
			if keySet.Match(key) {
				t.Fatalf("case %v (%v): action %v: unexpected key %v in condition key set",
					i+1, testCase.expectedDescription, testCase.action, key)
			}
		}
	}
}

func TestWarehouseFormatVersionActions(t *testing.T) {
	for _, action := range []TableAction{
		S3TablesPutWarehouseFormatVersionAction,
		S3TablesGetWarehouseFormatVersionAction,
		S3TablesDeleteWarehouseFormatVersionAction,
	} {
		if !action.IsValid() {
			t.Errorf("%v must be valid", action)
		}
		if action.scope() != tableScopeWarehouse {
			t.Errorf("%v: got scope %v, want warehouse", action, action.scope())
		}
		keySet, ok := tableActionConditionKeyMap[Action(action)]
		if !ok {
			t.Fatalf("%v: no condition key set registered", action)
		}
		if !keySet.Match(condition.S3TablesWarehouseTag.ToKey()) {
			t.Errorf("%v: missing warehouse tag condition key", action)
		}
	}
}

func TestDefaultTablesPoliciesWarehouseFormatVersion(t *testing.T) {
	for _, name := range []string{"tablesReadOnly", "tablesReadWrite"} {
		p, ok := findDefaultPolicy(name)
		if !ok {
			t.Fatalf("%s default policy not found", name)
		}
		var actions ActionSet
		for _, s := range p.Statements {
			if s.Effect == Allow {
				actions = s.Actions
			}
		}
		if !actions.Contains(Action(S3TablesGetWarehouseFormatVersionAction)) {
			t.Errorf("%s must allow %v", name, S3TablesGetWarehouseFormatVersionAction)
		}
		for _, a := range []TableAction{S3TablesPutWarehouseFormatVersionAction, S3TablesDeleteWarehouseFormatVersionAction} {
			if actions.Contains(Action(a)) {
				t.Errorf("%s must not allow %v", name, a)
			}
		}
	}
}

func TestViewSecurityActions(t *testing.T) {
	viewKeys := []condition.Key{
		condition.S3TablesWarehouseTag.ToKey(),
		condition.S3TablesNamespace.ToKey(),
		condition.S3TablesViewName.ToKey(),
	}
	for action, want := range map[TableAction][]condition.Key{
		S3TablesGetViewDataAction:      viewKeys,
		S3TablesSetViewSecurityAction:  viewKeys,
		S3TablesResolveViewChainAction: viewKeys[:2],
	} {
		if !action.IsValid() {
			t.Errorf("%v must be valid", action)
		}
		if action.scope() != tableScopeWarehouse {
			t.Errorf("%v: got scope %v, want warehouse", action, action.scope())
		}
		keySet, ok := tableActionConditionKeyMap[Action(action)]
		if !ok {
			t.Fatalf("%v: no condition key set registered", action)
		}
		for _, k := range want {
			if !keySet.Match(k) {
				t.Errorf("%v: missing condition key %v", action, k)
			}
		}
	}
	if tableActionConditionKeyMap[Action(S3TablesResolveViewChainAction)].Match(condition.S3TablesViewName.ToKey()) {
		t.Errorf("%v is about the caller, not a view, and must not take s3tables:viewName", S3TablesResolveViewChainAction)
	}
}

func TestViewSecurityActionsWildcards(t *testing.T) {
	getAll := Action("s3tables:Get*")
	if !getAll.Match(Action(S3TablesGetViewDataAction)) {
		t.Errorf("s3tables:Get* must grant %v", S3TablesGetViewDataAction)
	}
	for _, a := range []TableAction{S3TablesSetViewSecurityAction, S3TablesResolveViewChainAction} {
		if getAll.Match(Action(a)) {
			t.Errorf("s3tables:Get* must not grant %v", a)
		}
	}
}

func TestResolveViewChainGrantedOnlyByName(t *testing.T) {
	res, err := ParseResource("arn:aws:s3tables:::bucket/*")
	if err != nil {
		t.Fatal(err)
	}
	allow := func(actions ...Action) Statement {
		return Statement{Effect: Allow, Actions: NewActionSet(actions...), Resources: NewResourceSet(res)}
	}
	notAction := allow()
	notAction.NotActions = NewActionSet(Action("s3:*"))
	deny := allow(Action(AllS3TablesActions))
	deny.Effect = Deny
	resolve := Action(S3TablesResolveViewChainAction)

	args := Args{AccountName: "engine", Action: resolve, BucketName: "bucket", ObjectName: "wh"}
	for _, tc := range []struct {
		name       string
		statements []Statement
		want       bool
	}{
		{"named", []Statement{allow(resolve)}, true},
		{"named next to a wildcard", []Statement{allow(Action(AllS3TablesActions), resolve)}, true},
		{"s3tables:*", []Statement{allow(Action(AllS3TablesActions))}, false},
		{"*", []Statement{allow(Action("*"))}, false},
		{"prefix wildcard", []Statement{allow(Action("s3tables:Resolve*"))}, false},
		{"NotAction", []Statement{notAction}, false},
		{"wildcard Deny", []Statement{allow(resolve), deny}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := Policy{Version: DefaultVersion, Statements: tc.statements}
			if got := p.IsAllowed(args); got != tc.want {
				t.Errorf("IsAllowed = %v, want %v", got, tc.want)
			}
			bp := BucketPolicy{Version: DefaultVersion}
			for _, s := range tc.statements {
				bp.Statements = append(bp.Statements, BPStatement{
					Effect: s.Effect, Principal: NewPrincipal("*"), Actions: s.Actions, NotActions: s.NotActions, Resources: s.Resources,
				})
			}
			bpArgs := BucketPolicyArgs{AccountName: args.AccountName, Action: args.Action, BucketName: args.BucketName, ObjectName: args.ObjectName}
			if got := bp.IsAllowed(bpArgs); got != tc.want {
				t.Errorf("bucket policy IsAllowed = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestDefaultPoliciesDoNotGrantResolveViewChain(t *testing.T) {
	args := Args{AccountName: "admin", Action: Action(S3TablesResolveViewChainAction), BucketName: "bucket", ObjectName: "wh"}
	for _, name := range []string{"tablesAdmin", "consoleAdmin", "tablesReadWrite", "tablesReadOnly"} {
		p, ok := findDefaultPolicy(name)
		if !ok {
			t.Fatalf("%s default policy not found", name)
		}
		if p.IsAllowed(args) {
			t.Errorf("%s must not grant %v through a wildcard", name, S3TablesResolveViewChainAction)
		}
	}
}

func TestDefaultTablesPoliciesViewSecurity(t *testing.T) {
	for _, name := range []string{"tablesReadOnly", "tablesReadWrite"} {
		p, ok := findDefaultPolicy(name)
		if !ok {
			t.Fatalf("%s default policy not found", name)
		}
		var actions ActionSet
		for _, s := range p.Statements {
			if s.Effect == Allow {
				actions = s.Actions
			}
		}
		if !actions.Contains(Action(S3TablesGetViewDataAction)) {
			t.Errorf("%s must allow %v", name, S3TablesGetViewDataAction)
		}
		for _, a := range []TableAction{S3TablesSetViewSecurityAction, S3TablesResolveViewChainAction} {
			if actions.Contains(Action(a)) {
				t.Errorf("%s must not allow %v", name, a)
			}
		}
	}
}

func TestRepairTableAction(t *testing.T) {
	action := S3TablesRepairTableAction
	if !action.IsValid() {
		t.Errorf("%v must be valid", action)
	}
	if action.scope() != tableScopeTable {
		t.Errorf("%v: got scope %v, want table", action, action.scope())
	}
	keySet, ok := tableActionConditionKeyMap[Action(action)]
	if !ok {
		t.Fatalf("%v: no condition key set registered", action)
	}
	if !keySet.Match(condition.S3TablesTableTag.ToKey()) {
		t.Errorf("%v: missing table tag condition key", action)
	}
	for _, name := range []string{"tablesReadOnly", "tablesReadWrite"} {
		p, ok := findDefaultPolicy(name)
		if !ok {
			t.Fatalf("%s default policy not found", name)
		}
		for _, s := range p.Statements {
			if s.Effect == Allow && s.Actions.Contains(Action(action)) {
				t.Errorf("%s must not allow %v", name, action)
			}
		}
	}
}
