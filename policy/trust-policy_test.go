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
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/minio/pkg/v3/policy/condition"
)

const (
	trustOkta     = "arn:minio:iam:::oidc-provider/okta"
	trustKeycloak = "arn:minio:iam:::oidc-provider/keycloak"
	trustAction   = `"sts:AssumeRoleWithWebIdentity"`
)

func trustDoc(statements ...string) string {
	return `{"Version":"2012-10-17","Statement":[` + strings.Join(statements, ",") + `]}`
}

// trustStatement builds a statement for one provider. condition is the JSON of
// the Condition element, omitted when empty.
func trustStatement(effect, provider, condition string) string {
	st := `{"Effect":"` + effect + `","Principal":{"Federated":"` + provider + `"},"Action":` + trustAction
	if condition != "" {
		st += `,"Condition":` + condition
	}
	return st + "}"
}

func mustParseTrustPolicy(t *testing.T, doc string) *TrustPolicy {
	t.Helper()
	p, err := ParseTrustPolicyForWrite([]byte(doc))
	if err != nil {
		t.Fatalf("parsing %v: %v", doc, err)
	}
	return p
}

func TestParseTrustPolicyForWrite(t *testing.T) {
	allow := func(principal, action string) string {
		return `{"Effect":"Allow","Principal":` + principal + `,"Action":` + action + `}`
	}
	federated := `{"Federated":"` + trustOkta + `"}`
	withCondition := func(condition string) string {
		return trustDoc(trustStatement("Allow", trustOkta, condition))
	}
	withKey := func(key string) string {
		return withCondition(`{"StringEquals":{"` + key + `":"v"}}`)
	}

	testCases := []struct {
		name    string
		doc     string
		wantErr string
	}{
		{name: "minimal", doc: trustDoc(trustStatement("Allow", trustOkta, ""))},
		{name: "no version, ID, Sid and lists", doc: `{"Id":"x","Statement":[{"Sid":"a","Effect":"Deny","Principal":{"Federated":["` + trustOkta + `","` + trustKeycloak + `"]},"Action":[` + trustAction + `]}]}`},
		{name: "claim key", doc: withKey("jwt:dataset_groups")},
		{name: "claim key with every allowed character", doc: withKey("jwt:A.b-c_9")},
		{name: "server keys", doc: withCondition(`{"IpAddress":{"aws:SourceIp":"10.0.0.0/8"},"Bool":{"aws:SecureTransport":"true"},"DateLessThan":{"aws:CurrentTime":"2030-01-01T00:00:00Z"},"NumericLessThanEquals":{"sts:DurationSeconds":"3600"}}`)},

		{name: "not JSON", doc: `{`, wantErr: "unexpected end"},
		{name: "unknown document key", doc: `{"Version":"2012-10-17","Statements":[]}`, wantErr: "'Statements' is not supported"},
		{name: "bad version", doc: `{"Version":"2008-10-17","Statement":[` + allow(federated, trustAction) + `]}`, wantErr: "invalid version"},
		{name: "no statement", doc: `{"Version":"2012-10-17"}`, wantErr: "no statements"},
		{name: "empty statement list", doc: trustDoc(), wantErr: "no statements"},
		{name: "Resource", doc: trustDoc(`{"Effect":"Allow","Principal":` + federated + `,"Action":` + trustAction + `,"Resource":"*"}`), wantErr: "'Resource' is not supported"},
		{name: "NotPrincipal", doc: trustDoc(`{"Effect":"Deny","NotPrincipal":` + federated + `,"Action":` + trustAction + `}`), wantErr: "'NotPrincipal' is not supported"},
		{name: "NotAction", doc: trustDoc(`{"Effect":"Allow","Principal":` + federated + `,"NotAction":` + trustAction + `}`), wantErr: "'NotAction' is not supported"},
		{name: "bad effect", doc: trustDoc(trustStatement("allow", trustOkta, "")), wantErr: "invalid Effect"},
		{name: "no Principal", doc: trustDoc(`{"Effect":"Allow","Action":` + trustAction + `}`), wantErr: "must name a Federated"},
		{name: "wildcard Principal", doc: trustDoc(allow(`"*"`, trustAction)), wantErr: "must be an object"},
		{name: "AWS Principal", doc: trustDoc(allow(`{"AWS":"*"}`, trustAction)), wantErr: "'AWS' is not supported"},
		{name: "AWS beside Federated", doc: trustDoc(allow(`{"AWS":[],"Federated":"`+trustOkta+`"}`, trustAction)), wantErr: "'AWS' is not supported"},
		{name: "empty Federated", doc: trustDoc(allow(`{"Federated":[]}`, trustAction)), wantErr: "must name a Federated"},
		{name: "not a provider ARN", doc: trustDoc(trustStatement("Allow", "okta", "")), wantErr: "not an OpenID provider ARN"},
		{name: "provider ARN with a region", doc: trustDoc(trustStatement("Allow", "arn:minio:iam:us-east-1::oidc-provider/okta", "")), wantErr: "not an OpenID provider ARN"},
		{name: "provider ARN without a name", doc: trustDoc(trustStatement("Allow", "arn:minio:iam:::oidc-provider/", "")), wantErr: "not an OpenID provider ARN"},
		{name: "provider wildcard", doc: trustDoc(trustStatement("Deny", "arn:minio:iam:::oidc-provider/*", "")), wantErr: "not an OpenID provider ARN"},
		{name: "no Action", doc: trustDoc(`{"Effect":"Allow","Principal":` + federated + `}`), wantErr: "Action of a trust policy"},
		{name: "other Action", doc: trustDoc(allow(federated, `"sts:AssumeRole"`)), wantErr: "Action of a trust policy"},
		{name: "Action wildcard", doc: trustDoc(allow(federated, `"sts:*"`)), wantErr: "Action of a trust policy"},
		{name: "extra Action", doc: trustDoc(allow(federated, `[`+trustAction+`,"sts:AssumeRole"]`)), wantErr: "Action of a trust policy"},
		{name: "empty Condition", doc: withCondition(`{}`), wantErr: "condition must not be empty"},
		{name: "null Condition", doc: withCondition(`null`), wantErr: "condition must not be empty"},
		{name: "operator without a key", doc: withCondition(`{"StringEquals":{}}`), wantErr: "'StringEquals' names no key"},
		{name: "null operator", doc: withCondition(`{"ForAllValues:StringEquals":null}`), wantErr: "names no key"},
		{name: "operator without a key beside another", doc: withCondition(`{"StringEquals":{"jwt:sub":"a"},"IpAddress":{}}`), wantErr: "'IpAddress' names no key"},
		{name: "claim key without a name", doc: withKey("jwt:"), wantErr: "invalid condition key"},
		{name: "claim key with a slash", doc: withKey("jwt:a/b"), wantErr: "invalid condition key"},
		{name: "known claim key with a slash", doc: withKey("jwt:groups/"), wantErr: "invalid condition key"},
		{name: "claim URL", doc: withKey("jwt:https://example.com/roles"), wantErr: "invalid condition key"},
		{name: "claim key with a space", doc: withKey("jwt:a b"), wantErr: "invalid condition key"},
		{name: "user key", doc: withKey("aws:username"), wantErr: "invalid condition key"},
		{name: "S3 key", doc: withKey("s3:prefix"), wantErr: "invalid condition key"},
		{name: "server key with a variable", doc: withKey("aws:SourceIp/x"), wantErr: "invalid condition key"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseTrustPolicyForWrite([]byte(tc.doc))
			switch {
			case tc.wantErr == "" && err != nil:
				t.Fatalf("unexpected error: %v", err)
			case tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)):
				t.Fatalf("expected error containing %q, got %v", tc.wantErr, err)
			}
		})
	}
}

func TestTrustPolicyIsAllowed(t *testing.T) {
	allowOkta := trustStatement("Allow", trustOkta, "")
	groups := trustStatement("Allow", trustOkta, `{"StringEquals":{"jwt:groups":["analysts","admins"]}}`)
	claim := trustStatement("Allow", trustOkta, `{"StringEquals":{"jwt:dataset_groups":"finance"}}`)
	duration := trustStatement("Allow", trustOkta, `{"NumericLessThanEquals":{"sts:DurationSeconds":"3600"}}`)
	denyContractors := trustStatement("Deny", trustOkta, `{"StringLike":{"jwt:email":"*@contractor.example"}}`)
	server := trustStatement("Allow", trustOkta, `{"IpAddress":{"aws:SourceIp":"10.0.0.0/8"},"Bool":{"aws:SecureTransport":"true"},"DateLessThan":{"aws:CurrentTime":"2030-01-01T00:00:00Z"}}`)
	serverValues := func(ip, secure, now string) map[string][]string {
		return map[string][]string{"SourceIp": {ip}, "SecureTransport": {secure}, "CurrentTime": {now}}
	}

	testCases := []struct {
		name     string
		doc      string
		provider string
		values   map[string][]string
		want     bool
	}{
		{"allow", trustDoc(allowOkta), trustOkta, nil, true},
		{"empty statements", trustDoc(), trustOkta, nil, false},
		{"provider mismatch", trustDoc(allowOkta), trustKeycloak, nil, false},
		{"provider name is case sensitive", trustDoc(allowOkta), "arn:minio:iam:::oidc-provider/Okta", nil, false},
		{"Deny wins when first", trustDoc(trustStatement("Deny", trustOkta, ""), allowOkta), trustOkta, nil, false},
		{"Deny wins when last", trustDoc(allowOkta, trustStatement("Deny", trustOkta, "")), trustOkta, nil, false},
		{"Deny of another provider", trustDoc(allowOkta, trustStatement("Deny", trustKeycloak, "")), trustOkta, nil, true},
		{"Deny alone", trustDoc(trustStatement("Deny", trustKeycloak, "")), trustOkta, nil, false},
		{"Deny condition matches", trustDoc(allowOkta, denyContractors), trustOkta, map[string][]string{"email": {"a@contractor.example"}}, false},
		{"Deny condition does not match", trustDoc(allowOkta, denyContractors), trustOkta, map[string][]string{"email": {"a@example.com"}}, true},
		{"array claim", trustDoc(groups), trustOkta, map[string][]string{"groups": {"dev", "admins"}}, true},
		{"array claim without a match", trustDoc(groups), trustOkta, map[string][]string{"groups": {"dev"}}, false},
		{"missing claim", trustDoc(groups), trustOkta, nil, false},
		{"known claim name is case sensitive", trustDoc(groups), trustOkta, map[string][]string{"Groups": {"admins"}}, false},
		{"custom claim", trustDoc(claim), trustOkta, map[string][]string{"dataset_groups": {"finance"}}, true},
		{"custom claim value mismatch", trustDoc(claim), trustOkta, map[string][]string{"dataset_groups": {"Finance"}}, false},
		{"custom claim name is case sensitive", trustDoc(claim), trustOkta, map[string][]string{"Dataset_groups": {"finance"}}, false},
		{
			"mixed case claim",
			trustDoc(trustStatement("Allow", trustOkta, `{"StringEquals":{"jwt:Dataset_Groups":"finance"}}`)),
			trustOkta,
			map[string][]string{"Dataset_Groups": {"finance"}},
			true,
		},
		{"duration within the limit", trustDoc(duration), trustOkta, map[string][]string{"DurationSeconds": {"3600"}}, true},
		{"duration above the limit", trustDoc(duration), trustOkta, map[string][]string{"DurationSeconds": {"3601"}}, false},
		{"duration absent", trustDoc(duration), trustOkta, nil, false},
		{"duration header spelling", trustDoc(duration), trustOkta, map[string][]string{"Durationseconds": {"1"}}, false},
		{
			"source IP header spelling",
			trustDoc(trustStatement("Allow", trustOkta, `{"IpAddress":{"aws:SourceIp":"10.0.0.0/8"}}`)),
			trustOkta,
			map[string][]string{"Sourceip": {"10.1.2.3"}},
			false,
		},
		{
			"secure transport header spelling",
			trustDoc(trustStatement("Allow", trustOkta, `{"Bool":{"aws:SecureTransport":"true"}}`)),
			trustOkta,
			map[string][]string{"Securetransport": {"true"}},
			false,
		},
		{
			"current time header spelling",
			trustDoc(trustStatement("Allow", trustOkta, `{"DateLessThan":{"aws:CurrentTime":"2030-01-01T00:00:00Z"}}`)),
			trustOkta,
			map[string][]string{"Currenttime": {"2026-01-01T00:00:00Z"}},
			false,
		},
		{"server keys", trustDoc(server), trustOkta, serverValues("10.1.2.3", "true", "2026-01-01T00:00:00Z"), true},
		{"source IP outside", trustDoc(server), trustOkta, serverValues("192.0.2.1", "true", "2026-01-01T00:00:00Z"), false},
		{"insecure transport", trustDoc(server), trustOkta, serverValues("10.1.2.3", "false", "2026-01-01T00:00:00Z"), false},
		{"too late", trustDoc(server), trustOkta, serverValues("10.1.2.3", "true", "2031-01-01T00:00:00Z"), false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			p, err := ParseTrustPolicy([]byte(tc.doc))
			if err != nil {
				t.Fatal(err)
			}
			if got := p.IsAllowed(tc.provider, tc.values); got != tc.want {
				t.Fatalf("IsAllowed = %v, want %v", got, tc.want)
			}
		})
	}
}

// Documents the write path refuses can still be stored. They must not grant
// more than they say.
func TestTrustPolicyStoredUnderOtherRules(t *testing.T) {
	allow := trustStatement("Allow", trustOkta, "")

	testCases := []struct {
		name string
		doc  string
		want bool
	}{
		{"Allow naming no provider", trustDoc(`{"Effect":"Allow","Principal":{"AWS":"*"},"Action":` + trustAction + `}`), false},
		{"Allow naming no action", trustDoc(`{"Effect":"Allow","Principal":{"Federated":"` + trustOkta + `"}}`), false},
		{"Allow of another action", trustDoc(`{"Effect":"Allow","Principal":{"Federated":"` + trustOkta + `"},"Action":"sts:AssumeRole"}`), false},
		{"Deny naming no provider", trustDoc(allow, `{"Effect":"Deny","NotPrincipal":{"Federated":"`+trustKeycloak+`"},"Action":`+trustAction+`}`), false},
		{"Deny naming no action", trustDoc(allow, `{"Effect":"Deny","Principal":{"Federated":"`+trustOkta+`"},"NotAction":"sts:AssumeRole"}`), false},
		{"Deny of another action", trustDoc(allow, `{"Effect":"Deny","Principal":{"Federated":"`+trustOkta+`"},"Action":"sts:AssumeRole"}`), true},
		{"Deny of provider *", trustDoc(allow, trustStatement("Deny", "*", "")), false},
		{"Deny of every provider name", trustDoc(allow, trustStatement("Deny", "arn:minio:iam:::oidc-provider/*", "")), false},
		{"Deny of a provider pattern", trustDoc(allow, trustStatement("Deny", "arn:minio:iam:::oidc-provider/okt?", "")), false},
		{"Deny of a wildcard whose condition fails", trustDoc(allow, trustStatement("Deny", "*", `{"StringEquals":{"jwt:sub":"a"}}`)), true},
		{"Allow of a wildcard", trustDoc(trustStatement("Allow", "*", "")), false},
		{"lowercase deny", trustDoc(allow, trustStatement("deny", trustOkta, "")), false},
		{"lowercase deny of another provider", trustDoc(allow, trustStatement("deny", trustKeycloak, "")), true},
		{"lowercase allow", trustDoc(trustStatement("allow", trustOkta, "")), false},
		{"lowercase allow beside an Allow", trustDoc(allow, trustStatement("allow", trustOkta, "")), false},
		{"no Effect", trustDoc(allow, trustStatement("", trustOkta, "")), false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			p, err := ParseTrustPolicy([]byte(tc.doc))
			if err != nil {
				t.Fatal(err)
			}
			if got := p.IsAllowed(trustOkta, nil); got != tc.want {
				t.Fatalf("IsAllowed = %v, want %v", got, tc.want)
			}
		})
	}
}

// A trust policy is stored as its own JSON, so marshaling must keep every
// condition, claim keys included.
func TestTrustPolicyRoundTrip(t *testing.T) {
	conditions := []string{
		`{"StringEquals":{"jwt:Dataset_Groups":["finance"]}}`,
		`{"StringNotEquals":{"jwt:tenant":["a"]}}`,
		`{"StringEqualsIgnoreCase":{"jwt:tenant":["a"]}}`,
		`{"StringLike":{"jwt:department":["eng-*"]}}`,
		`{"ForAllValues:StringEquals":{"jwt:groups":["a","b"]}}`,
		`{"ForAnyValue:StringLike":{"jwt:roles":["a*"]}}`,
		`{"BinaryEquals":{"jwt:blob":["aGVsbG8="]}}`,
		`{"Null":{"jwt:act":true}}`,
		`{"NumericGreaterThan":{"jwt:level":3}}`,
		`{"DateGreaterThan":{"jwt:hired":"2020-01-01T00:00:00Z"}}`,
		`{"NotIpAddress":{"aws:SourceIp":["10.0.0.0/8"]}}`,
		`{"Bool":{"aws:SecureTransport":"true"}}`,
		`{"NumericLessThanEquals":{"sts:DurationSeconds":3600}}`,
	}

	for _, cond := range conditions {
		t.Run(cond, func(t *testing.T) {
			p := mustParseTrustPolicy(t, trustDoc(trustStatement("Allow", trustOkta, cond)))
			data, err := json.Marshal(p)
			if err != nil {
				t.Fatal(err)
			}
			again := mustParseTrustPolicy(t, string(data))
			want, got := p.Statements[0].Conditions, again.Statements[0].Conditions
			if len(got) != 1 || !got.Equals(want) {
				t.Fatalf("conditions changed: %v became %v (%s)", want, got, data)
			}
		})
	}
}

func TestTrustPolicyFederatedProviders(t *testing.T) {
	p := mustParseTrustPolicy(t, trustDoc(
		trustStatement("Allow", trustOkta, ""),
		trustStatement("Deny", trustKeycloak, ""),
		trustStatement("Allow", trustOkta, ""),
	))
	want := []string{trustKeycloak, trustOkta}
	if got := p.FederatedProviders(); !slices.Equal(got, want) {
		t.Fatalf("FederatedProviders = %v, want %v", got, want)
	}
}

// A trust condition's keys match the same names as identity policy keys.
func TestTrustConditionKeysMatchByName(t *testing.T) {
	p := mustParseTrustPolicy(t, trustDoc(trustStatement("Allow", trustOkta,
		`{"StringEquals":{"jwt:sub":"a"},"IpAddress":{"aws:SourceIp":"10.0.0.0/8"}}`)))
	keys := p.Statements[0].Conditions.Keys()
	for _, name := range []condition.KeyName{condition.JWTSub, condition.AWSSourceIP} {
		if !keys.Match(name.ToKey()) {
			t.Errorf("%v does not match %v", keys, name)
		}
	}
	if keys.Match(condition.JWTIss.ToKey()) {
		t.Errorf("%v matches %v", keys, condition.JWTIss)
	}
}

// Claim keys are open in trust policies only.
func TestTrustClaimKeyStaysOutOfIdentityPolicies(t *testing.T) {
	cond := `{"StringEquals":{"jwt:dataset_groups":"finance"}}`
	identity := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":` + trustAction + `,"Condition":` + cond + `}]}`
	if _, err := ParseConfig(strings.NewReader(identity)); err == nil || !strings.Contains(err.Error(), "invalid condition key") {
		t.Fatalf("identity policy: expected an invalid condition key error, got %v", err)
	}

	p := mustParseTrustPolicy(t, trustDoc(trustStatement("Allow", trustOkta, cond)))
	st := Statement{Effect: Allow, Actions: p.Statements[0].Actions, Conditions: p.Statements[0].Conditions}
	if err := st.isValidStrict(); err == nil {
		t.Fatal("identity statement accepted a trust claim key")
	}
}

func TestDefaultPoliciesRoleActions(t *testing.T) {
	testCases := []struct {
		policy string
		action AdminAction
		want   bool
	}{
		{"iamAdmin", CreateRoleAdminAction, true},
		{"iamAdmin", DeleteRoleAdminAction, true},
		{"iamAdmin", GetRoleAdminAction, true},
		{"securityAuditAdmin", GetRoleAdminAction, true},
		{"securityAuditAdmin", CreateRoleAdminAction, false},
		{"securityAuditAdmin", DeleteRoleAdminAction, false},
		{"consoleAdmin", CreateRoleAdminAction, true},
	}

	for _, tc := range testCases {
		p, ok := findDefaultPolicy(tc.policy)
		if !ok {
			t.Fatalf("%s default policy not found", tc.policy)
		}
		if got := p.IsAllowed(Args{AccountName: "a", Action: Action(tc.action)}); got != tc.want {
			t.Errorf("%s allows %s = %v, want %v", tc.policy, tc.action, got, tc.want)
		}
	}
}

// A stored Allow the write path refuses for its keys or operators grants
// nothing, also after a round trip. The same Deny still applies.
func TestTrustPolicyStoredUnsupported(t *testing.T) {
	principal := `"Principal":{"Federated":"` + trustOkta + `"},"Action":` + trustAction
	statement := func(effect, extra string) string {
		return `{"Effect":"` + effect + `",` + principal + extra + `}`
	}

	extras := map[string]string{
		"NotAction":             `,"NotAction":` + trustAction,
		"NotPrincipal":          `,"NotPrincipal":{"Federated":"` + trustKeycloak + `"}`,
		"Resource":              `,"Resource":"arn:aws:s3:::a"`,
		"unknown statement key": `,"NotBefore":"2030-01-01"`,
		"null unknown key":      `,"Resource":null`,
		"keyless operator":      `,"Condition":{"StringEquals":{}}`,
		"qualified Null":        `,"Condition":{"ForAllValues:Null":{"jwt:g":true}}`,
		"qualified numeric":     `,"Condition":{"ForAllValues:NumericLessThanEquals":{"jwt:g":3}}`,
		"qualified negation":    `,"Condition":{"ForAnyValue:StringNotEquals":{"jwt:g":"bad"}}`,
	}
	docs := map[string][2]string{}
	for name, extra := range extras {
		docs[name] = [2]string{
			trustDoc(statement("Allow", extra)),
			trustDoc(statement("Allow", ""), statement("Deny", extra)),
		}
	}
	for name, principal := range map[string]string{
		"unknown principal key": `{"Federated":"` + trustOkta + `","Service":"a"}`,
		"AWS principal":         `{"Federated":"` + trustOkta + `","AWS":"*"}`,
	} {
		st := `{"Effect":"Allow","Principal":` + principal + `,"Action":` + trustAction + `}`
		docs[name] = [2]string{
			trustDoc(st),
			trustDoc(statement("Allow", ""), strings.Replace(st, "Allow", "Deny", 1)),
		}
	}
	docs["unknown document key"] = [2]string{
		`{"Version":"2012-10-17","NotBefore":"2030-01-01","Statement":[` + statement("Allow", "") + `]}`,
		`{"Version":"2012-10-17","NotBefore":"2030-01-01","Statement":[` + statement("Allow", "") + `,` + statement("Deny", "") + `]}`,
	}

	values := map[string][]string{"g": {"1", "10", "bad", "ok"}}
	for name, pair := range docs {
		for i, doc := range pair {
			t.Run(name+[]string{" Allow", " Deny"}[i], func(t *testing.T) {
				p, err := ParseTrustPolicy([]byte(doc))
				if err != nil {
					t.Fatal(err)
				}
				data, err := json.Marshal(p)
				if err != nil {
					t.Fatal(err)
				}
				again, err := ParseTrustPolicy(data)
				if err != nil {
					t.Fatal(err)
				}
				copied := *again
				for _, p := range []TrustPolicy{*p, *again, copied} {
					if p.IsAllowed(trustOkta, values) {
						t.Fatalf("allowed by %s", data)
					}
				}
			})
		}
	}
}

func TestTrustPolicySetQualifiers(t *testing.T) {
	refused := []string{
		"StringNotEquals", "StringNotEqualsIgnoreCase", "StringNotLike",
		"IpAddress", "NotIpAddress", "Null", "Bool",
		"NumericEquals", "NumericNotEquals", "NumericLessThan", "NumericLessThanEquals",
		"NumericGreaterThan", "NumericGreaterThanIfExists", "NumericGreaterThanEquals",
		"DateEquals", "DateNotEquals", "DateLessThan", "DateLessThanEquals",
		"DateGreaterThan", "DateGreaterThanEquals",
	}
	values := map[string]string{
		"IpAddress": `"10.0.0.0/8"`, "NotIpAddress": `"10.0.0.0/8"`,
		"Null": "true", "Bool": `"true"`,
	}
	for _, op := range refused {
		value, ok := values[op]
		switch {
		case ok:
		case strings.HasPrefix(op, "Date"):
			value = `"2020-01-01T00:00:00Z"`
		case strings.HasPrefix(op, "Numeric"):
			value = "3"
		default:
			value = `"a"`
		}
		key := "jwt:g"
		if strings.HasSuffix(op, "IpAddress") {
			key = "aws:SourceIp"
		} else if op == "Bool" {
			key = "aws:SecureTransport"
		}
		for _, qualifier := range []string{"ForAllValues:", "ForAnyValue:"} {
			for _, effect := range []string{"Allow", "Deny"} {
				doc := trustDoc(trustStatement(effect, trustOkta, `{"`+qualifier+op+`":{"`+key+`":`+value+`}}`))
				if _, err := ParseTrustPolicyForWrite([]byte(doc)); err == nil || !strings.Contains(err.Error(), "does not take") {
					t.Errorf("%s %s%s: expected a refusal, got %v", effect, qualifier, op, err)
				}
			}
		}
		// Unqualified, the operator stays accepted.
		mustParseTrustPolicy(t, trustDoc(trustStatement("Allow", trustOkta, `{"`+op+`":{"`+key+`":`+value+`}}`)))
	}

	// "YmFk" is base64 for "bad".
	for op, value := range map[string]string{
		"StringEquals": "bad", "StringEqualsIgnoreCase": "BAD", "StringLike": "ba*", "BinaryEquals": "YmFk",
	} {
		for _, tc := range []struct {
			qualifier string
			claim     []string
			match     bool
		}{
			{"ForAllValues", []string{"bad"}, true},
			{"ForAllValues", []string{"bad", "ok"}, false},
			{"ForAnyValue", []string{"bad", "ok"}, true},
			{"ForAnyValue", []string{"ok"}, false},
		} {
			cond := `{"` + tc.qualifier + `:` + op + `":{"jwt:g":"` + value + `"}}`
			values := map[string][]string{"g": tc.claim}
			allow := mustParseTrustPolicy(t, trustDoc(trustStatement("Allow", trustOkta, cond)))
			if got := allow.IsAllowed(trustOkta, values); got != tc.match {
				t.Errorf("Allow %s %v = %v, want %v", cond, tc.claim, got, tc.match)
			}
			deny := mustParseTrustPolicy(t, trustDoc(trustStatement("Allow", trustOkta, ""), trustStatement("Deny", trustOkta, cond)))
			if got := deny.IsAllowed(trustOkta, values); got == tc.match {
				t.Errorf("Deny %s %v = %v, want %v", cond, tc.claim, got, !tc.match)
			}
		}
	}
}

func TestTrustPolicyDuplicateKeys(t *testing.T) {
	allow := trustStatement("Allow", trustOkta, "")
	statement := func(cond string) string { return trustDoc(trustStatement("Allow", trustOkta, cond)) }

	for name, doc := range map[string]string{
		"Version":   `{"Version":"2012-10-17","Version":"2012-10-17","Statement":[` + allow + `]}`,
		"Statement": `{"Statement":[` + allow + `],"Statement":[` + allow + `]}`,
		"Effect":    trustDoc(strings.Replace(allow, `{`, `{"Effect":"Deny",`, 1)),
		"escaped":   trustDoc(strings.Replace(allow, `{`, `{"Eff\u0065ct":"Deny",`, 1)),
		"Principal": trustDoc(strings.Replace(allow, `"Federated"`, `"Federated":"`+trustKeycloak+`","Federated"`, 1)),
		"operator":  statement(`{"StringEquals":{"jwt:sub":"a"},"StringEquals":{"jwt:aud":"b"}}`),
		"key":       statement(`{"StringEquals":{"jwt:sub":"a","jwt:sub":"b"}}`),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseTrustPolicyForWrite([]byte(doc)); err == nil || !strings.Contains(err.Error(), "duplicate key") {
				t.Fatalf("expected a duplicate key error, got %v", err)
			}
		})
	}

	// The same key in different objects is fine.
	mustParseTrustPolicy(t, trustDoc(allow, allow))
	mustParseTrustPolicy(t, statement(`{"StringEquals":{"jwt:sub":"a"},"StringLike":{"jwt:sub":"a"}}`))

	for _, doc := range []string{"", "{", "[]", statement("") + "{}", statement("") + "x"} {
		if _, err := ParseTrustPolicyForWrite([]byte(doc)); err == nil {
			t.Errorf("accepted %q", doc)
		}
	}
}
