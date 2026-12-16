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

package condition

import (
	"encoding/base64"
	"reflect"
	"strings"
	"testing"

	"github.com/minio/minio-go/v7/pkg/set"
)

func TestStringEqualsFuncEvaluate(t *testing.T) {
	case1Function, err := newStringEqualsFunc(S3XAmzCopySource.ToKey(), NewValueSet(NewStringValue("mybucket/myobject")), "")
	if err != nil {
		t.Fatalf("unexpected error. %v\n", err)
	}

	case2Function, err := newStringEqualsFunc(S3LocationConstraint.ToKey(), NewValueSet(NewStringValue("eu-west-1"), NewStringValue("ap-southeast-1")), "")
	if err != nil {
		t.Fatalf("unexpected error. %v\n", err)
	}

	case3Function, err := newStringEqualsFunc(JWTGroups.ToKey(), NewValueSet(NewStringValue("prod"), NewStringValue("art")), forAllValues)
	if err != nil {
		t.Fatalf("unexpected error. %v\n", err)
	}

	case4Function, err := newStringEqualsFunc(JWTGroups.ToKey(), NewValueSet(NewStringValue("prod"), NewStringValue("art")), forAnyValue)
	if err != nil {
		t.Fatalf("unexpected error. %v\n", err)
	}

	case5Function, err := newStringEqualsFunc(S3LocationConstraint.ToKey(), NewValueSet(NewStringValue(S3LocationConstraint.ToKey().VarName())), "")
	if err != nil {
		t.Fatalf("unexpected error. %v\n", err)
	}

	case6Function, err := newStringEqualsFunc(NewKey(ExistingObjectTag, "security"), NewValueSet(NewStringValue("public")), "")
	if err != nil {
		t.Fatalf("unexpected error. %v\n", err)
	}

	testCases := []struct {
		function       Function
		values         map[string][]string
		expectedResult bool
	}{
		{case1Function, map[string][]string{"x-amz-copy-source": {"mybucket/myobject"}}, true},
		{case1Function, map[string][]string{"x-amz-copy-source": {"yourbucket/myobject"}}, false},
		{case1Function, map[string][]string{}, false},
		{case1Function, map[string][]string{"delimiter": {"/"}}, false},

		{case2Function, map[string][]string{"LocationConstraint": {"eu-west-1"}}, true},
		{case2Function, map[string][]string{"LocationConstraint": {"ap-southeast-1"}}, true},
		{case2Function, map[string][]string{"LocationConstraint": {"us-east-1"}}, false},
		{case2Function, map[string][]string{}, false},
		{case2Function, map[string][]string{"delimiter": {"/"}}, false},

		{case3Function, map[string][]string{"groups": {"prod", "art"}}, true},
		{case3Function, map[string][]string{"groups": {"art"}}, true},
		{case3Function, map[string][]string{}, true},
		{case3Function, map[string][]string{"delimiter": {"/"}}, true},

		{case4Function, map[string][]string{"groups": {"prod", "art"}}, true},
		{case4Function, map[string][]string{"groups": {"art"}}, true},
		{case4Function, map[string][]string{}, false},
		{case4Function, map[string][]string{"delimiter": {"/"}}, false},

		{case5Function, map[string][]string{"LocationConstraint": {"us-west-1"}}, true},

		{case6Function, map[string][]string{"ExistingObjectTag/security": {"public"}}, true},
		{case6Function, map[string][]string{"ExistingObjectTag/security": {"private"}}, false},
		{case6Function, map[string][]string{"ExistingObjectTag/project": {"foo"}}, false},
	}

	for i, testCase := range testCases {
		result := testCase.function.evaluate(testCase.values)

		if result != testCase.expectedResult {
			t.Fatalf("case %v: expected: %v, got: %v\n", i+1, testCase.expectedResult, result)
		}
	}
}

func TestStringNotEqualsFuncEvaluate(t *testing.T) {
	case1Function, err := newStringNotEqualsFunc(S3XAmzCopySource.ToKey(), NewValueSet(NewStringValue("mybucket/myobject")), "")
	if err != nil {
		t.Fatalf("unexpected error. %v\n", err)
	}

	case2Function, err := newStringNotEqualsFunc(S3LocationConstraint.ToKey(), NewValueSet(NewStringValue("eu-west-1"), NewStringValue("ap-southeast-1")), "")
	if err != nil {
		t.Fatalf("unexpected error. %v\n", err)
	}

	case3Function, err := newStringNotEqualsFunc(JWTGroups.ToKey(), NewValueSet(NewStringValue("prod"), NewStringValue("art")), forAllValues)
	if err != nil {
		t.Fatalf("unexpected error. %v\n", err)
	}

	case4Function, err := newStringNotEqualsFunc(JWTGroups.ToKey(), NewValueSet(NewStringValue("prod"), NewStringValue("art")), forAnyValue)
	if err != nil {
		t.Fatalf("unexpected error. %v\n", err)
	}

	testCases := []struct {
		function       Function
		values         map[string][]string
		expectedResult bool
	}{
		{case1Function, map[string][]string{"x-amz-copy-source": {"mybucket/myobject"}}, false},
		{case1Function, map[string][]string{"x-amz-copy-source": {"yourbucket/myobject"}}, true},
		{case1Function, map[string][]string{}, true},
		{case1Function, map[string][]string{"delimiter": {"/"}}, true},

		{case2Function, map[string][]string{"LocationConstraint": {"eu-west-1"}}, false},
		{case2Function, map[string][]string{"LocationConstraint": {"ap-southeast-1"}}, false},
		{case2Function, map[string][]string{"LocationConstraint": {"us-east-1"}}, true},
		{case2Function, map[string][]string{}, true},
		{case2Function, map[string][]string{"delimiter": {"/"}}, true},

		{case3Function, map[string][]string{"groups": {"prod", "art"}}, false},
		{case3Function, map[string][]string{"groups": {"art"}}, false},
		{case3Function, map[string][]string{}, false},
		{case3Function, map[string][]string{"delimiter": {"/"}}, false},

		{case4Function, map[string][]string{"groups": {"prod", "art"}}, false},
		{case4Function, map[string][]string{"groups": {"art"}}, false},
		{case4Function, map[string][]string{}, true},
		{case4Function, map[string][]string{"delimiter": {"/"}}, true},
	}

	for i, testCase := range testCases {
		result := testCase.function.evaluate(testCase.values)

		if result != testCase.expectedResult {
			t.Fatalf("case %v: expected: %v, got: %v\n", i+1, testCase.expectedResult, result)
		}
	}
}

func TestStringEqualsIgnoreCaseFuncEvaluate(t *testing.T) {
	case1Function, err := newStringEqualsIgnoreCaseFunc(S3XAmzCopySource.ToKey(), NewValueSet(NewStringValue("mybucket/MYOBJECT")), "")
	if err != nil {
		t.Fatalf("unexpected error. %v\n", err)
	}

	case2Function, err := newStringEqualsIgnoreCaseFunc(S3LocationConstraint.ToKey(), NewValueSet(NewStringValue("EU-WEST-1"), NewStringValue("AP-southeast-1")), "")
	if err != nil {
		t.Fatalf("unexpected error. %v\n", err)
	}

	case3Function, err := newStringEqualsIgnoreCaseFunc(JWTGroups.ToKey(), NewValueSet(NewStringValue("Prod"), NewStringValue("Art")), forAllValues)
	if err != nil {
		t.Fatalf("unexpected error. %v\n", err)
	}

	case4Function, err := newStringEqualsIgnoreCaseFunc(JWTGroups.ToKey(), NewValueSet(NewStringValue("Prod"), NewStringValue("Art")), forAnyValue)
	if err != nil {
		t.Fatalf("unexpected error. %v\n", err)
	}

	testCases := []struct {
		function       Function
		values         map[string][]string
		expectedResult bool
	}{
		{case1Function, map[string][]string{"x-amz-copy-source": {"mybucket/myobject"}}, true},
		{case1Function, map[string][]string{"x-amz-copy-source": {"yourbucket/myobject"}}, false},
		{case1Function, map[string][]string{}, false},
		{case1Function, map[string][]string{"delimiter": {"/"}}, false},

		{case2Function, map[string][]string{"LocationConstraint": {"eu-west-1"}}, true},
		{case2Function, map[string][]string{"LocationConstraint": {"ap-southeast-1"}}, true},
		{case2Function, map[string][]string{"LocationConstraint": {"us-east-1"}}, false},
		{case2Function, map[string][]string{}, false},
		{case2Function, map[string][]string{"delimiter": {"/"}}, false},

		{case3Function, map[string][]string{"groups": {"prod", "art"}}, true},
		{case3Function, map[string][]string{"groups": {"art"}}, true},
		{case3Function, map[string][]string{}, true},
		{case3Function, map[string][]string{"delimiter": {"/"}}, true},

		{case4Function, map[string][]string{"groups": {"prod", "art"}}, true},
		{case4Function, map[string][]string{"groups": {"art"}}, true},
		{case4Function, map[string][]string{}, false},
		{case4Function, map[string][]string{"delimiter": {"/"}}, false},
	}

	for i, testCase := range testCases {
		result := testCase.function.evaluate(testCase.values)

		if result != testCase.expectedResult {
			t.Fatalf("case %v: expected: %v, got: %v\n", i+1, testCase.expectedResult, result)
		}
	}
}

func TestStringNotEqualsIgnoreCaseFuncEvaluate(t *testing.T) {
	case1Function, err := newStringNotEqualsIgnoreCaseFunc(S3XAmzCopySource.ToKey(), NewValueSet(NewStringValue("mybucket/MYOBJECT")), "")
	if err != nil {
		t.Fatalf("unexpected error. %v\n", err)
	}

	case2Function, err := newStringNotEqualsIgnoreCaseFunc(S3LocationConstraint.ToKey(), NewValueSet(NewStringValue("EU-WEST-1"), NewStringValue("AP-southeast-1")), "")
	if err != nil {
		t.Fatalf("unexpected error. %v\n", err)
	}

	case3Function, err := newStringNotEqualsIgnoreCaseFunc(JWTGroups.ToKey(), NewValueSet(NewStringValue("Prod"), NewStringValue("Art")), forAllValues)
	if err != nil {
		t.Fatalf("unexpected error. %v\n", err)
	}

	case4Function, err := newStringNotEqualsIgnoreCaseFunc(JWTGroups.ToKey(), NewValueSet(NewStringValue("Prod"), NewStringValue("Art")), forAnyValue)
	if err != nil {
		t.Fatalf("unexpected error. %v\n", err)
	}

	testCases := []struct {
		function       Function
		values         map[string][]string
		expectedResult bool
	}{
		{case1Function, map[string][]string{"x-amz-copy-source": {"mybucket/myobject"}}, false},
		{case1Function, map[string][]string{"x-amz-copy-source": {"yourbucket/myobject"}}, true},
		{case1Function, map[string][]string{}, true},
		{case1Function, map[string][]string{"delimiter": {"/"}}, true},

		{case2Function, map[string][]string{"LocationConstraint": {"eu-west-1"}}, false},
		{case2Function, map[string][]string{"LocationConstraint": {"ap-southeast-1"}}, false},
		{case2Function, map[string][]string{"LocationConstraint": {"us-east-1"}}, true},
		{case2Function, map[string][]string{}, true},
		{case2Function, map[string][]string{"delimiter": {"/"}}, true},

		{case3Function, map[string][]string{"groups": {"prod", "art"}}, false},
		{case3Function, map[string][]string{"groups": {"art"}}, false},
		{case3Function, map[string][]string{}, false},
		{case3Function, map[string][]string{"delimiter": {"/"}}, false},

		{case4Function, map[string][]string{"groups": {"prod", "art"}}, false},
		{case4Function, map[string][]string{"groups": {"art"}}, false},
		{case4Function, map[string][]string{}, true},
		{case4Function, map[string][]string{"delimiter": {"/"}}, true},
	}

	for i, testCase := range testCases {
		result := testCase.function.evaluate(testCase.values)

		if result != testCase.expectedResult {
			t.Fatalf("case %v: expected: %v, got: %v\n", i+1, testCase.expectedResult, result)
		}
	}
}

func TestBinaryEqualsFuncEvaluate(t *testing.T) {
	case1Function, err := newBinaryEqualsFunc(
		S3XAmzCopySource.ToKey(),
		NewValueSet(NewStringValue(base64.StdEncoding.EncodeToString([]byte("mybucket/myobject")))),
		"",
	)
	if err != nil {
		t.Fatalf("unexpected error. %v\n", err)
	}

	case2Function, err := newBinaryEqualsFunc(
		S3LocationConstraint.ToKey(),
		NewValueSet(
			NewStringValue(base64.StdEncoding.EncodeToString([]byte("eu-west-1"))),
			NewStringValue(base64.StdEncoding.EncodeToString([]byte("ap-southeast-1"))),
		),
		"",
	)
	if err != nil {
		t.Fatalf("unexpected error. %v\n", err)
	}

	case3Function, err := newBinaryEqualsFunc(
		JWTGroups.ToKey(),
		NewValueSet(
			NewStringValue(base64.StdEncoding.EncodeToString([]byte("prod"))),
			NewStringValue(base64.StdEncoding.EncodeToString([]byte("art"))),
		),
		forAllValues,
	)
	if err != nil {
		t.Fatalf("unexpected error. %v\n", err)
	}

	case4Function, err := newBinaryEqualsFunc(
		JWTGroups.ToKey(),
		NewValueSet(NewStringValue(
			base64.StdEncoding.EncodeToString([]byte("prod"))),
			NewStringValue(base64.StdEncoding.EncodeToString([]byte("art"))),
		),
		forAnyValue,
	)
	if err != nil {
		t.Fatalf("unexpected error. %v\n", err)
	}

	testCases := []struct {
		function       Function
		values         map[string][]string
		expectedResult bool
	}{
		{case1Function, map[string][]string{"x-amz-copy-source": {"mybucket/myobject"}}, true},
		{case1Function, map[string][]string{"x-amz-copy-source": {"yourbucket/myobject"}}, false},
		{case1Function, map[string][]string{}, false},
		{case1Function, map[string][]string{"delimiter": {"/"}}, false},

		{case2Function, map[string][]string{"LocationConstraint": {"eu-west-1"}}, true},
		{case2Function, map[string][]string{"LocationConstraint": {"ap-southeast-1"}}, true},
		{case2Function, map[string][]string{"LocationConstraint": {"us-east-1"}}, false},
		{case2Function, map[string][]string{}, false},
		{case2Function, map[string][]string{"delimiter": {"/"}}, false},

		{case3Function, map[string][]string{"groups": {"prod", "art"}}, true},
		{case3Function, map[string][]string{"groups": {"art"}}, true},
		{case3Function, map[string][]string{}, true},
		{case3Function, map[string][]string{"delimiter": {"/"}}, true},

		{case4Function, map[string][]string{"groups": {"prod", "art"}}, true},
		{case4Function, map[string][]string{"groups": {"art"}}, true},
		{case4Function, map[string][]string{}, false},
		{case4Function, map[string][]string{"delimiter": {"/"}}, false},
	}

	for i, testCase := range testCases {
		result := testCase.function.evaluate(testCase.values)

		if result != testCase.expectedResult {
			t.Fatalf("case %v: expected: %v, got: %v\n", i+1, testCase.expectedResult, result)
		}
	}
}

func TestStringLikeFuncEvaluate(t *testing.T) {
	case1Function, err := newStringLikeFunc(S3XAmzCopySource.ToKey(), NewValueSet(NewStringValue("mybucket/myobject")), "")
	if err != nil {
		t.Fatalf("unexpected error. %v\n", err)
	}

	case2Function, err := newStringLikeFunc(S3LocationConstraint.ToKey(), NewValueSet(NewStringValue("eu-west-*"), NewStringValue("ap-southeast-1")), "")
	if err != nil {
		t.Fatalf("unexpected error. %v\n", err)
	}

	case3Function, err := newStringLikeFunc(JWTGroups.ToKey(), NewValueSet(NewStringValue("prod"), NewStringValue("art*")), forAllValues)
	if err != nil {
		t.Fatalf("unexpected error. %v\n", err)
	}

	case4Function, err := newStringLikeFunc(JWTGroups.ToKey(), NewValueSet(NewStringValue("prod*"), NewStringValue("art")), forAnyValue)
	if err != nil {
		t.Fatalf("unexpected error. %v\n", err)
	}

	testCases := []struct {
		function       Function
		values         map[string][]string
		expectedResult bool
	}{
		{case1Function, map[string][]string{"x-amz-copy-source": {"mybucket/myobject"}}, true},
		{case1Function, map[string][]string{"x-amz-copy-source": {"yourbucket/myobject"}}, false},
		{case1Function, map[string][]string{}, false},
		{case1Function, map[string][]string{"delimiter": {"/"}}, false},

		{case2Function, map[string][]string{"LocationConstraint": {"eu-west-1"}}, true},
		{case2Function, map[string][]string{"LocationConstraint": {"eu-west-2"}}, true},
		{case2Function, map[string][]string{"LocationConstraint": {"ap-southeast-1"}}, true},
		{case2Function, map[string][]string{"LocationConstraint": {"us-east-1"}}, false},
		{case2Function, map[string][]string{}, false},
		{case2Function, map[string][]string{"delimiter": {"/"}}, false},

		{case3Function, map[string][]string{"groups": {"prod", "arts"}}, true},
		{case3Function, map[string][]string{"groups": {"art"}}, true},
		{case3Function, map[string][]string{}, true},
		{case3Function, map[string][]string{"delimiter": {"/"}}, true},

		{case4Function, map[string][]string{"groups": {"prods", "art"}}, true},
		{case4Function, map[string][]string{"groups": {"art"}}, true},
		{case4Function, map[string][]string{}, false},
		{case4Function, map[string][]string{"delimiter": {"/"}}, false},
	}

	for i, testCase := range testCases {
		result := testCase.function.evaluate(testCase.values)

		if result != testCase.expectedResult {
			t.Fatalf("case %v: expected: %v, got: %v\n", i+1, testCase.expectedResult, result)
		}
	}
}

func TestStringNotLikeFuncEvaluate(t *testing.T) {
	case1Function, err := newStringNotLikeFunc(S3XAmzCopySource.ToKey(), NewValueSet(NewStringValue("mybucket/myobject")), "")
	if err != nil {
		t.Fatalf("unexpected error. %v\n", err)
	}

	case2Function, err := newStringNotLikeFunc(S3LocationConstraint.ToKey(), NewValueSet(NewStringValue("eu-west-*"), NewStringValue("ap-southeast-1")), "")
	if err != nil {
		t.Fatalf("unexpected error. %v\n", err)
	}

	case3Function, err := newStringNotLikeFunc(JWTGroups.ToKey(), NewValueSet(NewStringValue("prod"), NewStringValue("art*")), forAllValues)
	if err != nil {
		t.Fatalf("unexpected error. %v\n", err)
	}

	case4Function, err := newStringNotLikeFunc(JWTGroups.ToKey(), NewValueSet(NewStringValue("prod*"), NewStringValue("art")), forAnyValue)
	if err != nil {
		t.Fatalf("unexpected error. %v\n", err)
	}

	testCases := []struct {
		function       Function
		values         map[string][]string
		expectedResult bool
	}{
		{case1Function, map[string][]string{"x-amz-copy-source": {"mybucket/myobject"}}, false},
		{case1Function, map[string][]string{"x-amz-copy-source": {"yourbucket/myobject"}}, true},
		{case1Function, map[string][]string{}, true},
		{case1Function, map[string][]string{"delimiter": {"/"}}, true},

		{case2Function, map[string][]string{"LocationConstraint": {"eu-west-1"}}, false},
		{case2Function, map[string][]string{"LocationConstraint": {"eu-west-2"}}, false},
		{case2Function, map[string][]string{"LocationConstraint": {"ap-southeast-1"}}, false},
		{case2Function, map[string][]string{"LocationConstraint": {"us-east-1"}}, true},
		{case2Function, map[string][]string{}, true},
		{case2Function, map[string][]string{"delimiter": {"/"}}, true},

		{case3Function, map[string][]string{"groups": {"prod", "arts"}}, false},
		{case3Function, map[string][]string{"groups": {"art"}}, false},
		{case3Function, map[string][]string{}, false},
		{case3Function, map[string][]string{"delimiter": {"/"}}, false},

		{case4Function, map[string][]string{"groups": {"prods", "art"}}, false},
		{case4Function, map[string][]string{"groups": {"art"}}, false},
		{case4Function, map[string][]string{}, true},
		{case4Function, map[string][]string{"delimiter": {"/"}}, true},
	}

	for i, testCase := range testCases {
		result := testCase.function.evaluate(testCase.values)

		if result != testCase.expectedResult {
			t.Fatalf("case %v: expected: %v, got: %v\n", i+1, testCase.expectedResult, result)
		}
	}
}

func TestStringFuncKey(t *testing.T) {
	case1Function, err := newStringEqualsFunc(S3XAmzCopySource.ToKey(), NewValueSet(NewStringValue("mybucket/myobject")), "")
	if err != nil {
		t.Fatalf("unexpected error. %v\n", err)
	}

	testCases := []struct {
		function       Function
		expectedResult Key
	}{
		{case1Function, S3XAmzCopySource.ToKey()},
	}

	for i, testCase := range testCases {
		result := testCase.function.key()

		if result != testCase.expectedResult {
			t.Fatalf("case %v: expected: %v, got: %v\n", i+1, testCase.expectedResult, result)
		}
	}
}

func TestStringFuncName(t *testing.T) {
	case1Function, err := newStringEqualsFunc(S3XAmzCopySource.ToKey(), NewValueSet(NewStringValue("mybucket/myobject")), "")
	if err != nil {
		t.Fatalf("unexpected error. %v\n", err)
	}

	case2Function, err := newStringNotEqualsFunc(S3XAmzCopySource.ToKey(), NewValueSet(NewStringValue("mybucket/myobject")), "")
	if err != nil {
		t.Fatalf("unexpected error. %v\n", err)
	}

	case3Function, err := newStringEqualsIgnoreCaseFunc(S3XAmzCopySource.ToKey(), NewValueSet(NewStringValue("mybucket/MYOBJECT")), "")
	if err != nil {
		t.Fatalf("unexpected error. %v\n", err)
	}

	case4Function, err := newStringNotEqualsIgnoreCaseFunc(S3XAmzCopySource.ToKey(), NewValueSet(NewStringValue("mybucket/MYOBJECT")), "")
	if err != nil {
		t.Fatalf("unexpected error. %v\n", err)
	}

	case5Function, err := newBinaryEqualsFunc(
		S3XAmzCopySource.ToKey(),
		NewValueSet(NewStringValue(base64.StdEncoding.EncodeToString([]byte("mybucket/myobject")))),
		"",
	)
	if err != nil {
		t.Fatalf("unexpected error. %v\n", err)
	}

	case6Function, err := newStringLikeFunc(S3XAmzCopySource.ToKey(), NewValueSet(NewStringValue("mybucket/myobject")), "")
	if err != nil {
		t.Fatalf("unexpected error. %v\n", err)
	}

	case7Function, err := newStringNotLikeFunc(S3XAmzCopySource.ToKey(), NewValueSet(NewStringValue("mybucket/myobject")), "")
	if err != nil {
		t.Fatalf("unexpected error. %v\n", err)
	}

	case8Function, err := newStringLikeFunc(S3XAmzCopySource.ToKey(), NewValueSet(NewStringValue("mybucket/myobject")), forAllValues)
	if err != nil {
		t.Fatalf("unexpected error. %v\n", err)
	}

	case9Function, err := newStringNotLikeFunc(S3XAmzCopySource.ToKey(), NewValueSet(NewStringValue("mybucket/myobject")), forAnyValue)
	if err != nil {
		t.Fatalf("unexpected error. %v\n", err)
	}

	testCases := []struct {
		function       Function
		expectedResult name
	}{
		{case1Function, name{name: stringEquals}},
		{case2Function, name{name: stringNotEquals}},
		{case3Function, name{name: stringEqualsIgnoreCase}},
		{case4Function, name{name: stringNotEqualsIgnoreCase}},
		{case5Function, name{name: binaryEquals}},
		{case6Function, name{name: stringLike}},
		{case7Function, name{name: stringNotLike}},
		{case8Function, name{qualifier: forAllValues, name: stringLike}},
		{case9Function, name{qualifier: forAnyValue, name: stringNotLike}},
	}

	for i, testCase := range testCases {
		result := testCase.function.name()

		if result != testCase.expectedResult {
			t.Fatalf("case %v: expected: %v, got: %v\n", i+1, testCase.expectedResult, result)
		}
	}
}

func TestStringEqualsFuncToMap(t *testing.T) {
	case1Function, err := newStringEqualsFunc(S3XAmzCopySource.ToKey(), NewValueSet(NewStringValue("mybucket/myobject")), "")
	if err != nil {
		t.Fatalf("unexpected error. %v\n", err)
	}

	case1Result := map[Key]ValueSet{
		S3XAmzCopySource.ToKey(): NewValueSet(NewStringValue("mybucket/myobject")),
	}

	case2Function, err := newStringEqualsFunc(S3XAmzCopySource.ToKey(),
		NewValueSet(
			NewStringValue("mybucket/myobject"),
			NewStringValue("yourbucket/myobject"),
		),
		"",
	)
	if err != nil {
		t.Fatalf("unexpected error. %v\n", err)
	}

	case2Result := map[Key]ValueSet{
		S3XAmzCopySource.ToKey(): NewValueSet(
			NewStringValue("mybucket/myobject"),
			NewStringValue("yourbucket/myobject"),
		),
	}

	case3Function, err := newStringEqualsIgnoreCaseFunc(S3XAmzCopySource.ToKey(), NewValueSet(NewStringValue("mybucket/MYOBJECT")), "")
	if err != nil {
		t.Fatalf("unexpected error. %v\n", err)
	}

	case3Result := map[Key]ValueSet{
		S3XAmzCopySource.ToKey(): NewValueSet(NewStringValue("mybucket/MYOBJECT")),
	}

	case4Function, err := newBinaryEqualsFunc(
		S3XAmzCopySource.ToKey(),
		NewValueSet(NewStringValue(base64.StdEncoding.EncodeToString([]byte("mybucket/myobject")))),
		"",
	)
	if err != nil {
		t.Fatalf("unexpected error. %v\n", err)
	}

	case4Result := map[Key]ValueSet{
		S3XAmzCopySource.ToKey(): NewValueSet(NewStringValue(base64.StdEncoding.EncodeToString([]byte("mybucket/myobject")))),
	}

	testCases := []struct {
		f              Function
		expectedResult map[Key]ValueSet
	}{
		{case1Function, case1Result},
		{case2Function, case2Result},
		{case3Function, case3Result},
		{case4Function, case4Result},
		{&stringFunc{}, nil},
	}

	for i, testCase := range testCases {
		result := testCase.f.toMap()

		if !reflect.DeepEqual(result, testCase.expectedResult) {
			t.Fatalf("case %v: result: expected: %v, got: %v\n", i+1, testCase.expectedResult, result)
		}
	}
}

func TestStringFuncClone(t *testing.T) {
	case1Function, err := newStringEqualsFunc(S3XAmzCopySource.ToKey(), NewValueSet(NewStringValue("mybucket/myobject")), "")
	if err != nil {
		t.Fatalf("unexpected error. %v\n", err)
	}

	case1Result := &stringFunc{
		n:          name{name: stringEquals},
		k:          S3XAmzCopySource.ToKey(),
		values:     set.CreateStringSet("mybucket/myobject"),
		ignoreCase: false,
		base64:     false,
		negate:     false,
	}

	case2Function, err := newStringNotEqualsFunc(S3XAmzCopySource.ToKey(), NewValueSet(NewStringValue("mybucket/myobject")), "")
	if err != nil {
		t.Fatalf("unexpected error. %v\n", err)
	}

	case2Result := &stringFunc{
		n:          name{name: stringNotEquals},
		k:          S3XAmzCopySource.ToKey(),
		values:     set.CreateStringSet("mybucket/myobject"),
		ignoreCase: false,
		base64:     false,
		negate:     true,
	}

	case3Function, err := newStringEqualsIgnoreCaseFunc(S3XAmzCopySource.ToKey(), NewValueSet(NewStringValue("mybucket/MYOBJECT")), "")
	if err != nil {
		t.Fatalf("unexpected error. %v\n", err)
	}

	case3Result := &stringFunc{
		n:          name{name: stringEqualsIgnoreCase},
		k:          S3XAmzCopySource.ToKey(),
		values:     set.CreateStringSet("mybucket/MYOBJECT"),
		ignoreCase: true,
		base64:     false,
		negate:     false,
	}

	case4Function, err := newStringNotEqualsIgnoreCaseFunc(S3XAmzCopySource.ToKey(), NewValueSet(NewStringValue("mybucket/MYOBJECT")), "")
	if err != nil {
		t.Fatalf("unexpected error. %v\n", err)
	}

	case4Result := &stringFunc{
		n:          name{name: stringNotEqualsIgnoreCase},
		k:          S3XAmzCopySource.ToKey(),
		values:     set.CreateStringSet("mybucket/MYOBJECT"),
		ignoreCase: true,
		base64:     false,
		negate:     true,
	}

	case5Function, err := newBinaryEqualsFunc(
		S3XAmzCopySource.ToKey(),
		NewValueSet(NewStringValue(base64.StdEncoding.EncodeToString([]byte("mybucket/myobject")))),
		"",
	)
	if err != nil {
		t.Fatalf("unexpected error. %v\n", err)
	}

	case5Result := &stringFunc{
		n:          name{name: binaryEquals},
		k:          S3XAmzCopySource.ToKey(),
		values:     set.CreateStringSet("mybucket/myobject"),
		ignoreCase: false,
		base64:     true,
		negate:     false,
	}

	case6Function, err := newStringLikeFunc(S3XAmzCopySource.ToKey(), NewValueSet(NewStringValue("mybucket/myobject")), "")
	if err != nil {
		t.Fatalf("unexpected error. %v\n", err)
	}

	case6Result := &stringLikeFunc{stringFunc{
		n:          name{name: stringLike},
		k:          S3XAmzCopySource.ToKey(),
		values:     set.CreateStringSet("mybucket/myobject"),
		ignoreCase: false,
		base64:     false,
		negate:     false,
	}}

	case7Function, err := newStringNotLikeFunc(S3XAmzCopySource.ToKey(), NewValueSet(NewStringValue("mybucket/myobject")), "")
	if err != nil {
		t.Fatalf("unexpected error. %v\n", err)
	}

	case7Result := &stringLikeFunc{stringFunc{
		n:          name{name: stringNotLike},
		k:          S3XAmzCopySource.ToKey(),
		values:     set.CreateStringSet("mybucket/myobject"),
		ignoreCase: false,
		base64:     false,
		negate:     true,
	}}

	case8Function, err := newStringLikeFunc(S3XAmzCopySource.ToKey(), NewValueSet(NewStringValue("mybucket/myobject")), forAllValues)
	if err != nil {
		t.Fatalf("unexpected error. %v\n", err)
	}

	case8Result := &stringLikeFunc{stringFunc{
		n:          name{qualifier: forAllValues, name: stringLike},
		k:          S3XAmzCopySource.ToKey(),
		values:     set.CreateStringSet("mybucket/myobject"),
		ignoreCase: false,
		base64:     false,
		negate:     false,
	}}

	case9Function, err := newStringNotLikeFunc(S3XAmzCopySource.ToKey(), NewValueSet(NewStringValue("mybucket/myobject")), forAnyValue)
	if err != nil {
		t.Fatalf("unexpected error. %v\n", err)
	}

	case9Result := &stringLikeFunc{stringFunc{
		n:          name{qualifier: forAnyValue, name: stringNotLike},
		k:          S3XAmzCopySource.ToKey(),
		values:     set.CreateStringSet("mybucket/myobject"),
		ignoreCase: false,
		base64:     false,
		negate:     true,
	}}

	testCases := []struct {
		function       Function
		expectedResult Function
	}{
		{case1Function, case1Result},
		{case2Function, case2Result},
		{case3Function, case3Result},
		{case4Function, case4Result},
		{case5Function, case5Result},
		{case6Function, case6Result},
		{case7Function, case7Result},
		{case8Function, case8Result},
		{case9Function, case9Result},
	}

	for i, testCase := range testCases {
		result := testCase.function.clone()

		if !reflect.DeepEqual(result, testCase.expectedResult) {
			t.Fatalf("case %v: expected: %v, got: %v\n", i+1, testCase.expectedResult, result)
		}
	}
}

func TestNewStringFuncError(t *testing.T) {
	testCases := []struct {
		key       Key
		values    ValueSet
		qualifier string
	}{
		{S3XAmzCopySource.ToKey(), NewValueSet(NewStringValue("mybucket/myobject"), NewIntValue(7)), ""},
		{S3XAmzCopySource.ToKey(), NewValueSet(NewStringValue("mybucket")), ""},
		{S3XAmzServerSideEncryption.ToKey(), NewValueSet(NewStringValue("SSE-C")), ""},
		{S3XAmzServerSideEncryptionCustomerAlgorithm.ToKey(), NewValueSet(NewStringValue("SSE-C")), ""},
		{S3XAmzMetadataDirective.ToKey(), NewValueSet(NewStringValue("DUPLICATE")), ""},
		{S3XAmzContentSha256.ToKey(), NewValueSet(NewStringValue("")), ""},
		{S3XAmzCopySource.ToKey(), NewValueSet(NewStringValue("mybucket/myobject")), "For_All_Values"},
	}

	for i, testCase := range testCases {
		if _, err := newStringEqualsFunc(testCase.key, testCase.values, testCase.qualifier); err == nil {
			t.Errorf("case %v: error expected", i+1)
		}
	}

	if _, err := newBinaryEqualsFunc(S3XAmzCopySource.ToKey(), NewValueSet(NewStringValue("mybucket/myobject")), ""); err == nil {
		t.Errorf("error expected")
	}

	if _, err := newStringLikeFunc(S3XAmzCopySource.ToKey(), NewValueSet(NewStringValue("mybucket")), ""); err == nil {
		t.Errorf("error expected")
	}
}

func TestStringFuncEscapes(t *testing.T) {
	testCases := []struct {
		condValue string
		reqValue  string
		wantEqual bool
		wantLike  bool
	}{
		// ${*} is a literal asterisk to both operators. Only StringLike reads
		// an unescaped '*' as a wildcard.
		{"prefix${*}", "prefix*", true, true},
		{"prefix${*}", "prefixfoo", false, false},
		{"prefix*", "prefixfoo", false, true},
		{"${?}", "?", true, true},
		{"${?}", "a", false, false},
		{"${$}{aws:username}", "${aws:username}", true, true},
		{"${$}{aws:username}", "david", false, false},
		{"${aws:username}", "david", true, true},
	}

	for _, tc := range testCases {
		t.Run(tc.condValue+"|"+tc.reqValue, func(t *testing.T) {
			reqValues := map[string][]string{"prefix": {tc.reqValue}, "username": {"david"}}

			eqFunc, err := NewStringEqualsFunc("", S3Prefix.ToKey(), tc.condValue)
			if err != nil {
				t.Fatalf("NewStringEqualsFunc: %v", err)
			}
			if got := eqFunc.evaluate(reqValues); got != tc.wantEqual {
				t.Fatalf("StringEquals(%q).evaluate(%q) = %v, want %v", tc.condValue, tc.reqValue, got, tc.wantEqual)
			}

			likeFunc, err := newStringLikeFunc(S3Prefix.ToKey(), NewValueSet(NewStringValue(tc.condValue)), "")
			if err != nil {
				t.Fatalf("newStringLikeFunc: %v", err)
			}
			if got := likeFunc.evaluate(reqValues); got != tc.wantLike {
				t.Fatalf("StringLike(%q).evaluate(%q) = %v, want %v", tc.condValue, tc.reqValue, got, tc.wantLike)
			}
		})
	}
}

// A condition on the SSE-KMS key id holds for a key, whichever way the policy
// and the request spell it. The answer for every spelling pair must be the one
// the policy and the request give when both use the bare name.
func TestStringFuncKMSKeyIDSpelling(t *testing.T) {
	key := S3XAmzServerSideEncryptionAwsKmsKeyID.ToKey()
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	spellings := func(name string) []string { return []string{name, kmsKeyARNPrefix + name} }

	operators := []struct {
		name    string
		negated bool
		newFunc func(qualifier, value string) (Function, error)
	}{
		{stringEquals, false, func(q, v string) (Function, error) { return NewStringEqualsFunc(q, key, v) }},
		{stringNotEquals, true, func(q, v string) (Function, error) { return NewStringNotEqualsFunc(q, key, v) }},
		{stringEqualsIgnoreCase, false, func(q, v string) (Function, error) { return NewStringEqualsIgnoreCaseFunc(q, key, v) }},
		{stringNotEqualsIgnoreCase, true, func(q, v string) (Function, error) { return NewStringNotEqualsIgnoreCaseFunc(q, key, v) }},
		{stringLike, false, func(q, v string) (Function, error) { return NewStringLikeFunc(q, key, v) }},
		{stringNotLike, true, func(q, v string) (Function, error) { return NewStringNotLikeFunc(q, key, v) }},
		{binaryEquals, false, func(q, v string) (Function, error) { return NewBinaryEqualsFunc(q, key, b64(v)) }},
	}

	for _, op := range operators {
		for _, qualifier := range []string{"", forAnyValue, forAllValues} {
			for _, requested := range []string{"mykey", "otherkey"} {
				sameKey := requested == "mykey"
				for _, condValue := range spellings("mykey") {
					for _, reqValue := range spellings(requested) {
						f, err := op.newFunc(qualifier, condValue)
						if err != nil {
							t.Fatalf("%v: %v", op.name, err)
						}
						got := f.evaluate(map[string][]string{key.Name(): {reqValue}})
						if want := sameKey != op.negated; got != want {
							t.Errorf("%v %v: condition %q, request %q: got %v, want %v",
								qualifier, op.name, condValue, reqValue, got, want)
						}
					}
				}
			}
		}
	}
}

// A request value is read as the server reads it: only the lower-case prefix
// is removed, so a request with an upper-case prefix names another key. With
// IgnoreCase a policy value may write the prefix in any case, and it still
// names the key the server reads from the same value.
func TestStringFuncKMSKeyIDIgnoreCasePrefix(t *testing.T) {
	key := S3XAmzServerSideEncryptionAwsKmsKeyID.ToKey()
	testCases := []struct {
		name      string
		newFunc   func(qualifier string, key Key, values ...string) (Function, error)
		condValue string
		reqValue  string
		want      bool
	}{
		{"equals, upper-case prefix in the policy", NewStringEqualsIgnoreCaseFunc, "ARN:AWS:KMS:mykey", "mykey", true},
		{"not equals, upper-case prefix in the policy", NewStringNotEqualsIgnoreCaseFunc, "ARN:AWS:KMS:mykey", "mykey", false},
		{"equals, upper-case prefix in the request", NewStringEqualsIgnoreCaseFunc, "mykey", "ARN:AWS:KMS:mykey", false},
		{"equals, upper-case prefix in the request, prefix in the policy", NewStringEqualsIgnoreCaseFunc, "arn:aws:kms:mykey", "ARN:AWS:KMS:mykey", false},
		{"not equals, upper-case prefix in the request", NewStringNotEqualsIgnoreCaseFunc, "mykey", "ARN:AWS:KMS:mykey", true},
		{"equals, upper-case key name in the request", NewStringEqualsIgnoreCaseFunc, "mykey", "arn:aws:kms:MYKEY", true},
		{"equals, the same upper-case prefix on both sides", NewStringEqualsIgnoreCaseFunc, "ARN:AWS:KMS:mykey", "ARN:AWS:KMS:mykey", true},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			f, err := tc.newFunc("", key, tc.condValue)
			if err != nil {
				t.Fatal(err)
			}
			if got := f.evaluate(map[string][]string{key.Name(): {tc.reqValue}}); got != tc.want {
				t.Fatalf("condition %q, request %q: got %v, want %v", tc.condValue, tc.reqValue, got, tc.want)
			}
		})
	}

	// IgnoreCase matches whatever the case-sensitive operator matches.
	spellings := []string{"mykey", "MYKEY", "arn:aws:kms:mykey", "ARN:AWS:KMS:mykey", "arn:aws:kms:MYKEY", "arn:aws:kms:ARN:AWS:KMS:mykey"}
	for _, condValue := range spellings {
		equals, err := NewStringEqualsFunc("", key, condValue)
		if err != nil {
			t.Fatal(err)
		}
		ignoreCase, err := NewStringEqualsIgnoreCaseFunc("", key, condValue)
		if err != nil {
			t.Fatal(err)
		}
		for _, reqValue := range spellings {
			values := map[string][]string{key.Name(): {reqValue}}
			if equals.evaluate(values) && !ignoreCase.evaluate(values) {
				t.Errorf("condition %q, request %q: StringEquals matches and StringEqualsIgnoreCase does not", condValue, reqValue)
			}
		}
	}
}

// The prefix is removed once, as the server does, and only for the SSE-KMS key
// id. Nothing else about the comparison changes.
func TestStringFuncKMSKeyIDSpellingLimits(t *testing.T) {
	kmsKey := S3XAmzServerSideEncryptionAwsKmsKeyID.ToKey()
	arn := func(name string) string { return kmsKeyARNPrefix + name }

	testCases := []struct {
		name      string
		key       Key
		like      bool
		condValue string
		reqValue  string
		want      bool
	}{
		{"a doubled prefix names another key", kmsKey, false, arn("mykey"), arn(arn("mykey")), false},
		{"a doubled prefix matches itself", kmsKey, false, arn(arn("mykey")), arn(arn("mykey")), true},
		{"the prefix is case sensitive", kmsKey, false, "ARN:AWS:KMS:mykey", "mykey", false},
		{"other keys compare as written", S3XAmzStorageClass.ToKey(), false, arn("mykey"), "mykey", false},
		{"other keys compare as written, like", S3XAmzStorageClass.ToKey(), true, arn("my*"), "mykey", false},
		{"a pattern with the prefix matches the bare name", kmsKey, true, arn("my*"), "mykey", true},
		{"a bare pattern matches the ARN form", kmsKey, true, "my*", arn("mykey"), true},
		{"a pattern with the prefix rejects another key", kmsKey, true, arn("my*"), arn("otherkey"), false},
		{"a pattern is matched against the key name", kmsKey, true, "arn:*", arn("mykey"), false},
		{"a variable is expanded before the prefix is removed", kmsKey, false, arn("${aws:username}"), "david", true},
		{"the prefix alone is the empty key id", kmsKey, false, arn(""), "", true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			newFunc := NewStringEqualsFunc
			if tc.like {
				newFunc = NewStringLikeFunc
			}
			f, err := newFunc("", tc.key, tc.condValue)
			if err != nil {
				t.Fatal(err)
			}
			values := map[string][]string{"username": {"david"}, tc.key.Name(): {tc.reqValue}}
			if got := f.evaluate(values); got != tc.want {
				t.Fatalf("condition %q, request %q: got %v, want %v", tc.condValue, tc.reqValue, got, tc.want)
			}
		})
	}

	// A request that sends no key id matches no value, the empty one included.
	for _, condValue := range []string{"", arn(""), arn("mykey")} {
		f, err := NewStringEqualsFunc("", kmsKey, condValue)
		if err != nil {
			t.Fatal(err)
		}
		if f.evaluate(map[string][]string{}) {
			t.Fatalf("condition %q matched a request without a key id", condValue)
		}
	}

	// The policy document keeps the spelling its author wrote.
	f, err := NewStringEqualsFunc("", kmsKey, arn("mykey"))
	if err != nil {
		t.Fatal(err)
	}
	want := map[Key]ValueSet{kmsKey: NewValueSet(NewStringValue(arn("mykey")))}
	if got := f.toMap(); !reflect.DeepEqual(got, want) {
		t.Fatalf("toMap: got %v, want %v", got, want)
	}
}

// A condition on an Object Lock mode or legal hold status holds for the value,
// whichever case the policy and the request write it in, as the server reads
// both in any case.
func TestStringFuncObjectLockEnumCase(t *testing.T) {
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	spellings := func(v string) []string {
		return []string{v, strings.ToLower(v), strings.ToUpper(v[:1]) + strings.ToLower(v[1:])}
	}

	testCases := []struct {
		key   Key
		value string
		other string
	}{
		{S3ObjectLockMode.ToKey(), "COMPLIANCE", "GOVERNANCE"},
		{S3ObjectLockLegalHold.ToKey(), "OFF", "ON"},
	}

	for _, tc := range testCases {
		key := tc.key
		operators := []struct {
			name    string
			negated bool
			newFunc func(qualifier, value string) (Function, error)
		}{
			{stringEquals, false, func(q, v string) (Function, error) { return NewStringEqualsFunc(q, key, v) }},
			{stringNotEquals, true, func(q, v string) (Function, error) { return NewStringNotEqualsFunc(q, key, v) }},
			{stringEqualsIgnoreCase, false, func(q, v string) (Function, error) { return NewStringEqualsIgnoreCaseFunc(q, key, v) }},
			{stringNotEqualsIgnoreCase, true, func(q, v string) (Function, error) { return NewStringNotEqualsIgnoreCaseFunc(q, key, v) }},
			{stringLike, false, func(q, v string) (Function, error) { return NewStringLikeFunc(q, key, v) }},
			{stringNotLike, true, func(q, v string) (Function, error) { return NewStringNotLikeFunc(q, key, v) }},
			{binaryEquals, false, func(q, v string) (Function, error) { return NewBinaryEqualsFunc(q, key, b64(v)) }},
		}

		for _, op := range operators {
			for _, qualifier := range []string{"", forAnyValue, forAllValues} {
				for _, requested := range []string{tc.value, tc.other} {
					same := requested == tc.value
					for _, condValue := range spellings(tc.value) {
						for _, reqValue := range spellings(requested) {
							f, err := op.newFunc(qualifier, condValue)
							if err != nil {
								t.Fatalf("%v: %v", op.name, err)
							}
							got := f.evaluate(map[string][]string{key.Name(): {reqValue}})
							if want := same != op.negated; got != want {
								t.Errorf("%v %v %v: condition %q, request %q: got %v, want %v",
									key, qualifier, op.name, condValue, reqValue, got, want)
							}
						}
					}
				}
			}
		}
	}

	// The server upper-cases these values, so complıance (dotless ı) is stored as
	// COMPLIANCE. Lower-casing would not match it and would let it pass a Deny.
	mode := S3ObjectLockMode.ToKey()
	for _, tc := range []struct {
		name    string
		newFunc func(qualifier string, key Key, values ...string) (Function, error)
		want    bool
	}{
		{stringEquals, NewStringEqualsFunc, true},
		{stringEqualsIgnoreCase, NewStringEqualsIgnoreCaseFunc, true},
		{stringNotEquals, NewStringNotEqualsFunc, false},
	} {
		f, err := tc.newFunc("", mode, "COMPLIANCE")
		if err != nil {
			t.Fatal(err)
		}
		if got := f.evaluate(map[string][]string{mode.Name(): {"complıance"}}); got != tc.want {
			t.Errorf("%v: condition COMPLIANCE, request complıance: got %v, want %v", tc.name, got, tc.want)
		}
	}

	// A wildcard pattern matches in any case too.
	f, err := NewStringLikeFunc("", S3ObjectLockMode.ToKey(), "gov*")
	if err != nil {
		t.Fatal(err)
	}
	if !f.evaluate(map[string][]string{S3ObjectLockMode.ToKey().Name(): {"GOVERNANCE"}}) {
		t.Fatal(`condition "gov*" did not match request "GOVERNANCE"`)
	}

	// Other keys stay case-sensitive.
	f, err = NewStringEqualsFunc("", S3Prefix.ToKey(), "off")
	if err != nil {
		t.Fatal(err)
	}
	if f.evaluate(map[string][]string{S3Prefix.ToKey().Name(): {"OFF"}}) {
		t.Fatal(`condition "off" on s3:prefix matched request "OFF"`)
	}

	// The policy document keeps the spelling its author wrote.
	f, err = NewStringEqualsFunc("", S3ObjectLockLegalHold.ToKey(), "off")
	if err != nil {
		t.Fatal(err)
	}
	want := map[Key]ValueSet{S3ObjectLockLegalHold.ToKey(): NewValueSet(NewStringValue("off"))}
	if got := f.toMap(); !reflect.DeepEqual(got, want) {
		t.Fatalf("toMap: got %v, want %v", got, want)
	}
}
