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
	"testing"
)

func TestResourceIsBucketPattern(t *testing.T) {
	testCases := []struct {
		resource       Resource
		expectedResult bool
	}{
		{NewResource("*"), true},
		{NewResource("mybucket"), true},
		{NewResource("mybucket*"), true},
		{NewResource("mybucket?0"), true},
		{NewResource("*/*"), false},
		{NewResource("mybucket/*"), false},
		{NewResource("mybucket*/myobject"), false},
		{NewResource("mybucket?0/2010/photos/*"), false},

		{NewKMSResource("*"), true},
		{NewKMSResource("mykey"), true},
		{NewKMSResource("mykey*"), true},
		{NewKMSResource("mykey?0"), true},
	}

	for i, testCase := range testCases {
		result := testCase.resource.isBucketPattern()

		if result != testCase.expectedResult {
			t.Fatalf("case %v: expected: %v, got: %v", i+1, testCase.expectedResult, result)
		}
	}
}

func TestResourceIsObjectPattern(t *testing.T) {
	testCases := []struct {
		resource       Resource
		expectedResult bool
	}{
		{NewResource("*"), true},
		{NewResource("mybucket*"), true},
		{NewResource("*/*"), true},
		{NewResource("mybucket/*"), true},
		{NewResource("mybucket*/myobject"), true},
		{NewResource("mybucket?0/2010/photos/*"), true},
		{NewResource("mybucket"), false},
		{NewResource("mybucket?0"), false},
	}

	for i, testCase := range testCases {
		result := testCase.resource.isObjectPattern()

		if result != testCase.expectedResult {
			t.Fatalf("case %v: expected: %v, got: %v", i+1, testCase.expectedResult, result)
		}
	}
}

func TestResourceIsValid(t *testing.T) {
	testCases := []struct {
		resource       Resource
		expectedResult bool
	}{
		{NewResource("*"), true},
		{NewResource("mybucket*"), true},
		{NewResource("*/*"), true},
		{NewResource("mybucket/*"), true},
		{NewResource("mybucket*/myobject"), true},
		{NewResource("mybucket?0/2010/photos/*"), true},
		{NewResource("mybucket"), true},
		{NewResource("mybucket?0"), true},
		{Resource{Pattern: "us-east-1:111122223333:bucket/demo/table/*", Type: ResourceARNS3Tables}, true},
		{NewResource("/*"), false},
		{NewResource(""), false},
		{Resource{Pattern: "", Type: ResourceARNS3Tables}, false},

		{NewKMSResource("*"), true},
		{NewKMSResource("mykey*"), true},
		{NewKMSResource("*/*"), false},
		{NewKMSResource("mykey/*"), false},
		{NewKMSResource("mykey/"), false},
		{NewKMSResource("./mykey"), false},
		{NewKMSResource("../../mykey"), false},
		{NewKMSResource(""), false},
	}

	for i, testCase := range testCases {
		result := testCase.resource.IsValid()

		if result != testCase.expectedResult {
			t.Fatalf("case %v: expected: %v, got: %v", i+1, testCase.expectedResult, result)
		}
	}
}

func TestResourceMatch(t *testing.T) {
	// Only test with valid resources (specifically, resources must not start
	// with '/')
	testCases := []struct {
		resource       Resource
		objectName     string
		expectedResult bool
	}{
		{NewResource("*"), "mybucket", true},
		{NewResource("*"), "mybucket/myobject", true},
		{NewResource("mybucket*"), "mybucket", true},
		{NewResource("mybucket*"), "mybucket/myobject", true},
		{NewResource("*/*"), "mybucket/myobject", true},
		{NewResource("mybucket/*"), "mybucket/myobject", true},
		{NewResource("mybucket*/myobject"), "mybucket/myobject", true},
		{NewResource("mybucket*/myobject"), "mybucket100/myobject", true},
		{NewResource("mybucket?0/2010/photos/*"), "mybucket20/2010/photos/1.jpg", true},
		{NewResource("mybucket"), "mybucket", true},
		{NewResource("mybucket?0"), "mybucket30", true},
		{NewResource("*/*"), "mybucket", false},
		{NewResource("mybucket/*"), "mybucket10/myobject", false},
		{NewResource("mybucket?0/2010/photos/*"), "mybucket0/2010/photos/1.jpg", false},
		{NewResource("mybucket"), "mybucket/myobject", false},
	}

	for i, testCase := range testCases {
		result := testCase.resource.Match(testCase.objectName, nil)

		if result != testCase.expectedResult {
			t.Fatalf("case %v: expected: %v, got: %v", i+1, testCase.expectedResult, result)
		}
	}
}

func TestResourceMarshalJSON(t *testing.T) {
	// Only test with valid resources (specifically, resources must not start
	// with '/')
	testCases := []struct {
		resource       Resource
		expectedResult []byte
		expectErr      bool
	}{
		{NewResource("*"), []byte(`"arn:aws:s3:::*"`), false},
		{NewResource("mybucket*"), []byte(`"arn:aws:s3:::mybucket*"`), false},
		{NewResource("mybucket"), []byte(`"arn:aws:s3:::mybucket"`), false},
		{NewResource("*/*"), []byte(`"arn:aws:s3:::*/*"`), false},
		{NewResource("mybucket/*"), []byte(`"arn:aws:s3:::mybucket/*"`), false},
		{NewResource("mybucket*/myobject"), []byte(`"arn:aws:s3:::mybucket*/myobject"`), false},
		{NewResource("mybucket?0/2010/photos/*"), []byte(`"arn:aws:s3:::mybucket?0/2010/photos/*"`), false},
		{Resource{Pattern: "bucket/demo/table/*", Type: ResourceARNS3Tables}, []byte(`"arn:aws:s3tables:::bucket/demo/table/*"`), false},
		{Resource{}, nil, true},
	}

	for i, testCase := range testCases {
		result, err := json.Marshal(testCase.resource)
		expectErr := (err != nil)

		if expectErr != testCase.expectErr {
			t.Fatalf("case %v: error: expected: %v, got: %v", i+1, testCase.expectErr, expectErr)
		}

		if !testCase.expectErr {
			if !reflect.DeepEqual(result, testCase.expectedResult) {
				t.Fatalf("case %v: result: expected: %v, got: %v", i+1, string(testCase.expectedResult), string(result))
			}
		}
	}
}

func TestResourceUnmarshalJSON(t *testing.T) {
	testCases := []struct {
		data           []byte
		expectedResult Resource
		expectErr      bool
	}{
		{[]byte(`"arn:aws:s3:::*"`), NewResource("*"), false},
		{[]byte(`"arn:aws:s3:::mybucket*"`), NewResource("mybucket*"), false},
		{[]byte(`"arn:aws:s3:::mybucket"`), NewResource("mybucket"), false},
		{[]byte(`"arn:aws:s3:::*/*"`), NewResource("*/*"), false},
		{[]byte(`"arn:aws:s3:::mybucket/*"`), NewResource("mybucket/*"), false},
		{[]byte(`"arn:aws:s3:::mybucket*/myobject"`), NewResource("mybucket*/myobject"), false},
		{[]byte(`"arn:aws:s3:::mybucket?0/2010/photos/*"`), NewResource("mybucket?0/2010/photos/*"), false},
		{[]byte(`"arn:aws:s3tables:::bucket/demo/table/*"`), Resource{Pattern: "bucket/demo/table/*", Type: ResourceARNS3Tables}, false},
		{[]byte(`"mybucket/myobject*"`), Resource{}, true},
		{[]byte(`"arn:aws:s3:::/*"`), Resource{}, true},
	}

	for i, testCase := range testCases {
		var result Resource
		err := json.Unmarshal(testCase.data, &result)
		expectErr := (err != nil)

		if expectErr != testCase.expectErr {
			t.Fatalf("case %v: error: expected: %v, got: %v", i+1, testCase.expectErr, expectErr)
		}

		if !testCase.expectErr {
			if !reflect.DeepEqual(result, testCase.expectedResult) {
				t.Fatalf("case %v: result: expected: %v, got: %v", i+1, testCase.expectedResult, result)
			}
		}
	}
}

func TestIsTableResourceString(t *testing.T) {
	tests := []struct {
		name string
		s    string
		want bool
	}{
		{
			name: "table without id",
			s:    "bucket/warehouse/table",
			want: true,
		},
		{
			name: "table with id",
			s:    "bucket/warehouse/table/uuid-123",
			want: true,
		},
		{
			name: "view without id",
			s:    "bucket/warehouse/view",
			want: true,
		},
		{
			name: "view with id",
			s:    "bucket/warehouse/view/view-uuid",
			want: true,
		},
		{
			name: "missing bucket name",
			s:    "bucket//table/uuid",
			want: false,
		},
		{
			name: "wrong prefix",
			s:    "wh/table/uuid",
			want: false,
		},
		{
			name: "not table or view kind",
			s:    "bucket/warehouse/other/uuid",
			want: false,
		},
		{
			name: "too many segments",
			s:    "bucket/wh/table/uuid/extra",
			want: false,
		},
		{
			name: "too few segments",
			s:    "bucket/onlybucket",
			want: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isTableResourceString(tt.s); got != tt.want {
				t.Fatalf("isTableResourceString(%q) = %v, want %v", tt.s, got, tt.want)
			}
		})
	}
}

func TestResourceValidate(t *testing.T) {
	testCases := []struct {
		resource  Resource
		expectErr bool
	}{
		{NewResource("mybucket/myobject*"), false},
		{NewResource("/myobject*"), true},
		{NewResource("/"), true},
	}

	for i, testCase := range testCases {
		err := testCase.resource.Validate()
		expectErr := (err != nil)

		if expectErr != testCase.expectErr {
			t.Fatalf("case %v: error: expected: %v, got: %v", i+1, testCase.expectErr, expectErr)
		}
	}
}

func TestResourceValidateBucket(t *testing.T) {
	testCases := []struct {
		resource   Resource
		bucketName string
		expectErr  bool
	}{
		{NewResource("mybucket/myobject*"), "mybucket", false},
		{NewResource("/myobject*"), "yourbucket", true},
		{NewResource("mybucket/myobject*"), "yourbucket", true},
		{NewResource("mybucket*a/myobject*"), "mybucket-east-a", false},

		// Following test cases **should validate** successfully - they are
		// corner cases for the given patterns and buckets.
		{NewResource("mybucket*a/myobject*"), "mybucket", false},
		{NewResource("mybucket*a/myobject*"), "mybucket22", false},
	}

	for i, testCase := range testCases {
		err := testCase.resource.ValidateBucket(testCase.bucketName)
		expectErr := (err != nil)

		if expectErr != testCase.expectErr {
			t.Errorf("case %v: error: expected: %v, got: %v", i+1, testCase.expectErr, expectErr)
		}
	}
}

func TestResourceMatchEscapes(t *testing.T) {
	conditionValues := map[string][]string{"username": {"david"}}

	testCases := []struct {
		pattern  string
		resource string
		want     bool
	}{
		// ${*} stands for a literal asterisk, not for the wildcard.
		{"mybucket/${*}", "mybucket/*", true},
		{"mybucket/${*}", "mybucket/foo", false},
		{"mybucket/${*}/*", "mybucket/*/foo", true},
		{"mybucket/${*}/*", "mybucket/bar/foo", false},
		// ${?} stands for a literal question mark.
		{"mybucket/${?}.txt", "mybucket/?.txt", true},
		{"mybucket/${?}.txt", "mybucket/a.txt", false},
		// ${$} stands for a literal dollar sign. What follows it is not read
		// as a variable.
		{"mybucket/${$}{aws:username}", "mybucket/${aws:username}", true},
		{"mybucket/${$}{aws:username}", "mybucket/david", false},
		{"mybucket/${$}100", "mybucket/$100", true},
		// Escapes and variables in the same pattern.
		{"mybucket/${aws:username}/${*}", "mybucket/david/*", true},
		{"mybucket/${aws:username}/${*}", "mybucket/david/x", false},
		// An unescaped wildcard keeps its meaning alongside an escape.
		{"mybucket/${*}-*", "mybucket/*-anything", true},
		{"mybucket/${*}-*", "mybucket/x-anything", false},
		// A backslash in the pattern is literal, not an escape of its own.
		{`mybucket/a\b/${*}`, `mybucket/a\b/*`, true},
		{`mybucket/a\b/${*}`, `mybucket/a\bx`, false},
	}

	for _, tc := range testCases {
		t.Run(tc.pattern+"|"+tc.resource, func(t *testing.T) {
			r := NewResource(tc.pattern)
			if got := r.Match(tc.resource, conditionValues); got != tc.want {
				t.Fatalf("Resource(%q).Match(%q) = %v, want %v", tc.pattern, tc.resource, got, tc.want)
			}
		})
	}
}

// A '*' or '?' in a variable's value matches only itself, never another name.
func TestResourceMatchVariableValueIsLiteral(t *testing.T) {
	conditionValues := map[string][]string{"username": {"team_*"}}
	r := NewResource("mybucket/users/${aws:username}/*")
	for resource, want := range map[string]bool{
		"mybucket/users/team_*/report.csv":       true,
		"mybucket/users/team_finance/report.csv": false,
	} {
		if got := r.Match(resource, conditionValues); got != want {
			t.Errorf("Match(%q) = %v, want %v", resource, got, want)
		}
	}
}

// TestResourceStarRoundTrip pins how "*" and "*"-prefixed strings parse and
// serialize. "*" used to come back as "**", which broke clients that match the
// policy JSON itself. A "*" followed by more text is not an ARN; it still loads
// so stored policies keep working, but ValidateStrict refuses it.
func TestResourceStarRoundTrip(t *testing.T) {
	testCases := []struct {
		value       string
		wantType    ResourceARNType
		wantPattern string
		wantString  string
		strictErr   bool
	}{
		{"*", ResourceARNAll, "*", "*", false},
		{"**", ResourceARNAll, "*", "*", false},
		{"***", ResourceARNAll, "**", "***", true},
		{"*-bucket", ResourceARNAll, "-bucket", "*-bucket", true},
		{"*bucket*", ResourceARNAll, "bucket*", "*bucket*", true},
		{"arn:aws:s3:::*", ResourceARNS3, "*", "arn:aws:s3:::*", false},
		{"arn:aws:s3:::mybucket/*", ResourceARNS3, "mybucket/*", "arn:aws:s3:::mybucket/*", false},
		{"arn:minio:kms:::*", ResourceARNKMS, "*", "arn:minio:kms:::*", false},
		{"arn:minio:kms:::my-key", ResourceARNKMS, "my-key", "arn:minio:kms:::my-key", false},
		{"arn:minio:memory:::*", ResourceARNMemory, "*", "arn:minio:memory:::*", false},
		{"arn:minio:memory:::cortex/agents/alpha", ResourceARNMemory, "cortex/agents/alpha", "arn:minio:memory:::cortex/agents/alpha", false},
		{"arn:aws:s3tables:::*", ResourceARNS3Tables, "*", "arn:aws:s3tables:::*", false},
		{"arn:aws:s3tables:::bucket/demo/table/*", ResourceARNS3Tables, "bucket/demo/table/*", "arn:aws:s3tables:::bucket/demo/table/*", false},
	}

	for _, tc := range testCases {
		t.Run(tc.value, func(t *testing.T) {
			r, err := ParseResource(tc.value)
			if err != nil {
				t.Fatalf("ParseResource: unexpected error %v", err)
			}
			if r.Type != tc.wantType || r.Pattern != tc.wantPattern {
				t.Fatalf("ParseResource = {%v %q}, want {%v %q}", r.Type, r.Pattern, tc.wantType, tc.wantPattern)
			}
			if !r.IsValid() {
				t.Fatalf("parsed but not valid: %#v", r)
			}
			if got := r.String(); got != tc.wantString {
				t.Errorf("String() = %q, want %q", got, tc.wantString)
			}

			data, err := json.Marshal(r)
			if err != nil {
				t.Fatalf("Marshal: %v", err)
			}
			wantJSON, _ := json.Marshal(tc.wantString)
			if string(data) != string(wantJSON) {
				t.Errorf("Marshal = %s, want %s", data, wantJSON)
			}
			var again Resource
			if err := json.Unmarshal(data, &again); err != nil {
				t.Fatalf("Unmarshal(%s): %v", data, err)
			}
			if again != r {
				t.Errorf("JSON round trip changed the resource: %#v -> %s -> %#v", r, data, again)
			}

			err = NewResourceSet(r).ValidateStrict()
			if tc.strictErr && err == nil {
				t.Error("ValidateStrict accepted it")
			}
			if !tc.strictErr && err != nil {
				t.Errorf("ValidateStrict: unexpected error %v", err)
			}
		})
	}
}

// TestResourceStarMatch guards matching for the wildcard forms, which the
// String fix must leave unchanged.
func TestResourceStarMatch(t *testing.T) {
	testCases := []struct {
		value    string
		resource string
		want     bool
	}{
		{"*", "mybucket", true},
		{"*", "mybucket/myobject", true},
		{"**", "mybucket/myobject", true},
		{"*-bucket", "-bucket", true},
		{"*-bucket", "my-bucket", false},
		{"*bucket*", "bucket-a", true},
		{"*bucket*", "mybucket", false},
	}

	for _, tc := range testCases {
		r, err := ParseResource(tc.value)
		if err != nil {
			t.Fatalf("ParseResource(%q): %v", tc.value, err)
		}
		if got := r.MatchResource(tc.resource); got != tc.want {
			t.Errorf("%q matching %q = %v, want %v", tc.value, tc.resource, got, tc.want)
		}
	}
}
