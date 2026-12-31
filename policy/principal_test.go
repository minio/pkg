// Copyright (c) 2015-2021 MinIO, Inc.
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
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/minio/minio-go/v7/pkg/set"
)

func TestPrincipalIsValid(t *testing.T) {
	testCases := []struct {
		principal      Principal
		expectedResult bool
	}{
		{NewPrincipal("*"), true},
		{NewPrincipal("arn:aws:iam::AccountNumber:root"), true},
		{NewPrincipal(), false},
		{NewFederatedPrincipal("arn:minio:iam:::oidc-provider/okta"), true},
		{NewFederatedPrincipal(), false},
	}

	for i, testCase := range testCases {
		result := testCase.principal.IsValid()

		if result != testCase.expectedResult {
			t.Fatalf("case %v: expected: %v, got: %v\n", i+1, testCase.expectedResult, result)
		}
	}
}

func TestPrincipalIntersection(t *testing.T) {
	testCases := []struct {
		principal            Principal
		principalToIntersect Principal
		expectedResult       set.StringSet
	}{
		{NewPrincipal("*"), NewPrincipal("*"), set.CreateStringSet("*")},
		{NewPrincipal("arn:aws:iam::AccountNumber:root"), NewPrincipal("arn:aws:iam::AccountNumber:myuser"), set.CreateStringSet()},
		{NewPrincipal(), NewPrincipal("*"), set.CreateStringSet()},
		{NewFederatedPrincipal("a", "b"), NewFederatedPrincipal("b"), set.CreateStringSet("b")},
		{NewFederatedPrincipal("a"), NewPrincipal("a"), set.CreateStringSet()},
	}

	for i, testCase := range testCases {
		result := testCase.principal.Intersection(testCase.principalToIntersect)

		if !reflect.DeepEqual(result, testCase.expectedResult) {
			t.Fatalf("case %v: expected: %v, got: %v\n", i+1, testCase.expectedResult, result)
		}
	}
}

func TestPrincipalMarshalJSON(t *testing.T) {
	testCases := []struct {
		principal      Principal
		expectedResult []byte
		expectErr      bool
	}{
		{NewPrincipal("*"), []byte(`{"AWS":["*"]}`), false},
		{NewPrincipal("arn:aws:iam::AccountNumber:*"), []byte(`{"AWS":["arn:aws:iam::AccountNumber:*"]}`), false},
		{NewPrincipal(), nil, true},
		{NewFederatedPrincipal("arn:minio:iam:::oidc-provider/okta"), []byte(`{"Federated":["arn:minio:iam:::oidc-provider/okta"]}`), false},
		{Principal{AWS: set.CreateStringSet("*"), Federated: set.CreateStringSet("p")}, []byte(`{"AWS":["*"],"Federated":["p"]}`), false},
	}

	for i, testCase := range testCases {
		result, err := json.Marshal(testCase.principal)
		expectErr := (err != nil)

		if expectErr != testCase.expectErr {
			t.Fatalf("case %v: error: expected: %v, got: %v\n", i+1, testCase.expectErr, expectErr)
		}

		if !testCase.expectErr {
			if !reflect.DeepEqual(result, testCase.expectedResult) {
				t.Fatalf("case %v: result: expected: %v, got: %v\n", i+1, string(testCase.expectedResult), string(result))
			}
		}
	}
}

func TestPrincipalMatch(t *testing.T) {
	testCases := []struct {
		principals     Principal
		principal      string
		expectedResult bool
	}{
		{NewPrincipal("*"), "AccountNumber", true},
		{NewPrincipal("arn:aws:iam::*"), "arn:aws:iam::AccountNumber:root", true},
		{NewPrincipal("arn:aws:iam::AccountNumber:*"), "arn:aws:iam::TestAccountNumber:root", false},
		{NewPrincipal("*"), "", true},
		{NewPrincipal("?alice"), "", false},
		{NewPrincipal("*?alice"), "", false},
		{NewPrincipal("?alice"), "xalice", true},
	}

	for i, testCase := range testCases {
		result := testCase.principals.Match(testCase.principal)

		if result != testCase.expectedResult {
			t.Fatalf("case %v: expected: %v, got: %v\n", i+1, testCase.expectedResult, result)
		}
	}
}

func TestPrincipalUnmarshalJSON(t *testing.T) {
	testCases := []struct {
		data           []byte
		expectedResult Principal
		expectErr      bool
	}{
		{[]byte(`"*"`), NewPrincipal("*"), false},
		{[]byte(`{"AWS": "*"}`), NewPrincipal("*"), false},
		{[]byte(`{"AWS": "arn:aws:iam::AccountNumber:*"}`), NewPrincipal("arn:aws:iam::AccountNumber:*"), false},
		{[]byte(`{"Federated": "arn:minio:iam:::oidc-provider/okta"}`), NewFederatedPrincipal("arn:minio:iam:::oidc-provider/okta"), false},
		{[]byte(`{"Federated": ["b", "a"]}`), NewFederatedPrincipal("a", "b"), false},
		{[]byte(`"arn:aws:iam::AccountNumber:*"`), NewPrincipal(), true},
		{[]byte(`["arn:aws:iam::AccountNumber:*", "arn:aws:iam:AnotherAccount:*"]`), NewPrincipal(), true},
	}

	for i, testCase := range testCases {
		var result Principal
		err := json.Unmarshal(testCase.data, &result)
		expectErr := (err != nil)

		if expectErr != testCase.expectErr {
			t.Fatalf("case %v: error: expected: %v, got: %v\n", i+1, testCase.expectErr, expectErr)
		}

		if !testCase.expectErr {
			if !reflect.DeepEqual(result, testCase.expectedResult) {
				t.Fatalf("case %v: result: expected: %v, got: %v\n", i+1, testCase.expectedResult, result)
			}
		}
	}
}

func TestPrincipalFederatedEqualsAndClone(t *testing.T) {
	federated := NewFederatedPrincipal("a")
	if federated.Equals(NewFederatedPrincipal("b")) || federated.Equals(NewPrincipal("a")) {
		t.Fatal("different principals compare equal")
	}
	for _, p := range []Principal{federated, NewPrincipal("a"), {AWS: set.CreateStringSet("a"), Federated: set.CreateStringSet("b")}} {
		clone := p.Clone()
		if !clone.Equals(p) {
			t.Fatalf("clone %v differs from %v", clone, p)
		}
	}
	clone := federated.Clone()
	clone.Federated.Add("b")
	if federated.Federated.Contains("b") {
		t.Fatal("clone shares the Federated set")
	}
}

// Only a role trust policy takes a Federated principal.
func TestFederatedPrincipalOutsideTrustPolicy(t *testing.T) {
	doc := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Federated":"p"},"Action":["s3:GetObject"],"Resource":["arn:aws:s3:::b/*"]}]}`
	if _, err := ParseBucketPolicyConfig(strings.NewReader(doc), "b"); err == nil || !strings.Contains(err.Error(), "invalid Principal") {
		t.Fatalf("bucket policy: expected an invalid Principal error, got %v", err)
	}

	// A statement built in code is refused too.
	built := BucketPolicy{Version: DefaultVersion, Statements: []BPStatement{
		NewBPStatement("", Allow, NewFederatedPrincipal("p"), NewActionSet(GetObjectAction), NewResourceSet(NewResource("b/*")), nil),
	}}
	if err := built.Validate("b"); err == nil || !strings.Contains(err.Error(), "invalid Principal") {
		t.Fatalf("built bucket policy: expected an invalid Principal error, got %v", err)
	}

	target := ResourcePolicyTarget{Warehouse: "wh"}
	tables := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"*","Federated":"p"},"Action":["s3tables:GetTable"],"Resource":["arn:aws:s3tables:::bucket/wh/table/*"]}]}`
	if _, err := ParseResourcePolicyForWrite([]byte(tables), target); err == nil || !strings.Contains(err.Error(), "Federated Principal") {
		t.Fatalf("resource policy: expected a Federated Principal error, got %v", err)
	}

	stored, err := ParseResourcePolicy([]byte(tables))
	if err != nil {
		t.Fatal(err)
	}
	if actions := stored.AllowedActions(); !actions.IsEmpty() {
		t.Fatalf("stored resource policy grants %v", actions)
	}
}

// A bucket policy drops a Federated entry beside AWS, so it marshals and
// compares as if it never held one.
func TestBucketPolicyDropsFederated(t *testing.T) {
	statement := func(principal string) string {
		return `{"Effect":"Allow","Principal":` + principal + `,"Action":["s3:GetObject"],"Resource":["arn:aws:s3:::b/*"]}`
	}
	doc := `{"Version":"2012-10-17","Statement":[` +
		statement(`{"AWS":"*","Federated":"p"}`) + `,` + statement(`{"AWS":"*"}`) + `]}`
	want := `{"Version":"2012-10-17","Statement":[` + statement(`{"AWS":["*"]}`) + `]}`

	var decoded BucketPolicy
	if err := json.Unmarshal([]byte(doc), &decoded); err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseBucketPolicyConfig(strings.NewReader(doc), "b")
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []BucketPolicy{decoded, *parsed} {
		got, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != want {
			t.Fatalf("marshaled %s, want %s", got, want)
		}
	}
}
