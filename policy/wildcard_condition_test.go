package policy

import (
	"strings"
	"testing"
)

func TestWildcardActionAllowsConditionKeys(t *testing.T) {
	for _, tc := range []struct {
		action, key string
	}{
		{"*", "aws:username"},
		{"*", "s3:prefix"},
		{"*", "aws:SourceIp"},
		{"admin:*", "aws:username"},
		{"s3:*", "s3:prefix"},
	} {
		t.Run(tc.action+"/"+tc.key, func(t *testing.T) {
			p := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["` + tc.action +
				`"],"Resource":["arn:aws:s3:::b/*"],"Condition":{"StringEquals":{"` + tc.key + `":"x"}}}]}`
			if _, err := ParseConfig(strings.NewReader(p)); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestWildcardActionRejectsForeignConditionKeys(t *testing.T) {
	p := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["admin:Server*"],` +
		`"Resource":["arn:aws:s3:::b/*"],"Condition":{"StringEquals":{"s3:LocationConstraint":"x"}}}]}`
	if _, err := ParseConfig(strings.NewReader(p)); err == nil {
		t.Fatal("expected s3:LocationConstraint to be rejected on admin:Server*")
	}
}
