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
	"bytes"
	"encoding/json"
	"slices"
	"strings"

	"github.com/minio/minio-go/v7/pkg/set"
	"github.com/minio/pkg/v3/policy/condition"
)

// oidcProviderARNPrefix starts the ARN naming an OpenID provider by its
// configuration name, an AIStor extension: it carries no account or region.
const oidcProviderARNPrefix = "arn:minio:iam:::oidc-provider/"

// TrustPolicy is the trust policy of an AIStor role. It names the OpenID
// providers whose tokens may assume the role through
// sts:AssumeRoleWithWebIdentity, and the conditions those tokens must meet.
//
// Store and transmit it as JSON and read it with ParseTrustPolicy, never gob:
// gob decodes conditions with the identity policy keys, which refuse custom
// claims and let the others read another spelling of their name.
type TrustPolicy struct {
	ID         ID               `json:"ID,omitempty"`
	Version    string           `json:"Version"`
	Statements []TrustStatement `json:"Statement"`

	// unsupported is a stored document with a key this release does not know.
	// Its Allow statements grant nothing, and it marshals as stored so that
	// reading it again cannot lift that.
	unsupported json.RawMessage
}

// UnmarshalJSON decodes the trust policy.
func (p *TrustPolicy) UnmarshalJSON(data []byte) error {
	type plain TrustPolicy
	var v plain
	if err := json.Unmarshal(data, &v); err != nil {
		return err
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(data, &doc); err != nil {
		return err
	}
	if checkTrustDocumentKeys(doc) != nil {
		v.unsupported = bytes.Clone(data)
	}
	*p = TrustPolicy(v)
	return nil
}

// MarshalJSON encodes the trust policy. A stored document with an unknown key
// is returned as it was read, whatever was changed since.
func (p TrustPolicy) MarshalJSON() ([]byte, error) {
	if p.unsupported != nil {
		return p.unsupported, nil
	}
	type plain TrustPolicy
	return json.Marshal(plain(p))
}

// TrustStatement is one statement of a TrustPolicy.
type TrustStatement struct {
	SID        ID                  `json:"Sid,omitempty"`
	Effect     Effect              `json:"Effect"`
	Principal  Principal           `json:"Principal"`
	Actions    ActionSet           `json:"Action"`
	Conditions condition.Functions `json:"Condition,omitempty"`

	// unsupported is a stored statement that the write rules for its keys and
	// condition operators refuse. Such an Allow grants nothing, and it marshals
	// as stored: the decoded fields do not keep what made it so.
	unsupported json.RawMessage
	// unenforceable marks conditions with a set qualifier this release cannot
	// apply, so a Deny ignores them.
	unenforceable bool
}

// UnmarshalJSON decodes the statement, reading its Condition with the keys a
// trust policy takes.
func (s *TrustStatement) UnmarshalJSON(data []byte) error {
	type plain TrustStatement
	var v struct {
		plain
		// Shadows plain's field, whose decoder refuses claim keys.
		Condition json.RawMessage `json:"Condition"`
	}
	if err := json.Unmarshal(data, &v); err != nil {
		return err
	}
	if v.Condition != nil {
		conditions, err := condition.ParseTrustFunctions(v.Condition)
		if err != nil {
			return err
		}
		v.Conditions = conditions
	}
	*s = TrustStatement(v.plain)
	if checkTrustStatementFields(data) != nil {
		s.unsupported = bytes.Clone(data)
	}
	s.unenforceable = v.Condition != nil && checkTrustSetQualifiers(v.Condition) != nil
	return nil
}

// MarshalJSON encodes the statement. A stored statement this release cannot
// enforce is returned as it was read, whatever was changed since.
func (s TrustStatement) MarshalJSON() ([]byte, error) {
	if s.unsupported != nil {
		return s.unsupported, nil
	}
	type plain TrustStatement
	return json.Marshal(plain(s))
}

// ParseTrustPolicy parses a stored trust policy. Only its shape and condition
// keys can fail it, so a policy saved under other write rules still loads. An
// Allow with a key or condition operator that ParseTrustPolicyForWrite refuses
// grants nothing, and so does every Allow of a document with an unknown key.
func ParseTrustPolicy(data []byte) (*TrustPolicy, error) {
	var p TrustPolicy
	if err := json.Unmarshal(data, &p); err != nil {
		return nil, Errorf("%w", err)
	}
	return &p, nil
}

// ParseTrustPolicyForWrite parses a trust policy about to be saved, refusing
// anything this release cannot enforce as written.
func ParseTrustPolicyForWrite(data []byte) (*TrustPolicy, error) {
	if err := checkTrustPolicyFields(data); err != nil {
		return nil, err
	}
	if err := checkDuplicateKeys(data); err != nil {
		return nil, err
	}
	p, err := ParseTrustPolicy(data)
	if err != nil {
		return nil, err
	}
	if err := p.validate(); err != nil {
		return nil, err
	}
	return p, nil
}

// checkDuplicateKeys refuses an object that repeats a key, at any depth:
// decoding keeps only the last value, so a condition or an Effect would be
// dropped without an error. data must be valid JSON.
func checkDuplicateKeys(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var walk func() error
	walk = func() error {
		token, err := dec.Token()
		if err != nil {
			return Errorf("%w", err)
		}
		delim, ok := token.(json.Delim)
		if !ok {
			return nil
		}
		seen := set.NewStringSet()
		for dec.More() {
			if delim == '{' {
				token, err := dec.Token()
				if err != nil {
					return Errorf("%w", err)
				}
				key, _ := token.(string)
				if seen.Contains(key) {
					return Errorf("duplicate key '%v' in a trust policy", key)
				}
				seen.Add(key)
			}
			if err := walk(); err != nil {
				return err
			}
		}
		// The closing delimiter.
		if _, err := dec.Token(); err != nil {
			return Errorf("%w", err)
		}
		return nil
	}
	return walk()
}

// checkTrustPolicyFields refuses keys the document must not carry, so that a
// Resource, NotPrincipal or NotAction is not silently dropped, and condition
// operators that cannot be enforced.
func checkTrustPolicyFields(data []byte) error {
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(data, &doc); err != nil {
		return Errorf("%w", err)
	}
	if err := checkTrustDocumentKeys(doc); err != nil {
		return err
	}
	var statements []json.RawMessage
	if raw, ok := doc["Statement"]; ok {
		if err := json.Unmarshal(raw, &statements); err != nil {
			return Errorf("%w", err)
		}
	}
	for _, st := range statements {
		if err := checkTrustStatementFields(st); err != nil {
			return err
		}
	}
	return nil
}

func checkTrustDocumentKeys(doc map[string]json.RawMessage) error {
	return checkKeys("a trust policy", doc, "ID", "Id", "Version", "Statement")
}

func checkTrustStatementFields(data []byte) error {
	var st map[string]json.RawMessage
	if err := json.Unmarshal(data, &st); err != nil {
		return Errorf("%w", err)
	}
	if err := checkKeys("a trust policy", st, "Sid", "Effect", "Principal", "Action", "Condition"); err != nil {
		return err
	}
	if raw, ok := st["Principal"]; ok {
		if err := checkTrustPrincipalFields(raw); err != nil {
			return err
		}
	}
	if raw, ok := st["Condition"]; ok {
		if err := checkTrustConditionFields(raw); err != nil {
			return err
		}
		return checkTrustSetQualifiers(raw)
	}
	return nil
}

func checkTrustPrincipalFields(data []byte) error {
	var principal map[string]json.RawMessage
	if err := json.Unmarshal(data, &principal); err != nil {
		return Errorf("Principal of a trust policy must be an object naming Federated OpenID providers")
	}
	return checkKeys("a trust policy Principal", principal, "Federated")
}

// checkTrustConditionFields refuses an operator with no keys: it tests nothing,
// so its statement would apply unconditionally.
func checkTrustConditionFields(data []byte) error {
	var operators map[string]map[string]json.RawMessage
	if err := json.Unmarshal(data, &operators); err != nil {
		return Errorf("%w", err)
	}
	for operator, keys := range operators {
		if len(keys) == 0 {
			return Errorf("condition operator '%v' names no key", operator)
		}
	}
	return nil
}

// checkTrustSetQualifiers refuses ForAllValues and ForAnyValue on operators
// that do not apply them to each value: the negated string operators negate the
// combined result, and the others drop the qualifier.
func checkTrustSetQualifiers(data []byte) error {
	var operators map[string]json.RawMessage
	if err := json.Unmarshal(data, &operators); err != nil {
		return Errorf("%w", err)
	}
	for operator := range operators {
		qualifier, name, _ := strings.Cut(operator, ":")
		if name == "" || qualifier == "" {
			continue
		}
		switch name {
		case "StringEquals", "StringEqualsIgnoreCase", "StringLike", "BinaryEquals":
		default:
			return Errorf("condition operator '%v' does not take %v", name, qualifier)
		}
	}
	return nil
}

func (p TrustPolicy) validate() error {
	if p.Version != DefaultVersion && p.Version != "" {
		return Errorf("invalid version '%v'", p.Version)
	}
	if len(p.Statements) == 0 {
		return Errorf("trust policy has no statements")
	}
	for _, s := range p.Statements {
		if err := s.validate(); err != nil {
			return err
		}
	}
	return nil
}

func (s TrustStatement) validate() error {
	if !s.Effect.IsValid() {
		return Errorf("invalid Effect %v", s.Effect)
	}
	if len(s.Principal.Federated) == 0 {
		return Errorf("Principal must name a Federated OpenID provider")
	}
	for _, provider := range s.Principal.Federated.ToSlice() {
		// Providers are compared exactly, so a wildcard names none.
		name, ok := strings.CutPrefix(provider, oidcProviderARNPrefix)
		if !ok || name == "" || isWildcardProvider(name) {
			return Errorf("Principal '%v' is not an OpenID provider ARN '%v<name>'", provider, oidcProviderARNPrefix)
		}
	}
	if len(s.Actions) != 1 || !s.Actions.Contains(Action(AssumeRoleWithWebIdentityAction)) {
		return Errorf("Action of a trust policy must be %v", AssumeRoleWithWebIdentityAction)
	}
	return nil
}

func isWildcardProvider(provider string) bool {
	return strings.ContainsAny(provider, "*?")
}

// appliesTo reports whether the statement, taken to have effect, matches a
// token of providerARN described by values. What only a policy stored under
// other write rules can hold fails closed: an unsupported Allow never applies,
// and a Deny naming no provider, a wildcard one or no action applies, as does
// one whatever its unenforceable conditions say.
func (s TrustStatement) appliesTo(effect Effect, providerARN string, values map[string][]string) bool {
	deny := effect == Deny
	if !deny && s.unsupported != nil {
		return false
	}
	federated := s.Principal.Federated
	everyProvider := deny && (len(federated) == 0 || slices.ContainsFunc(federated.ToSlice(), isWildcardProvider))
	if !everyProvider && !federated.Contains(providerARN) {
		return false
	}
	if !s.Actions.Match(Action(AssumeRoleWithWebIdentityAction)) && (!deny || len(s.Actions) > 0) {
		return false
	}
	return deny && s.unenforceable || evaluateConditions(effect, s.Conditions, values)
}

// IsAllowed reports whether a token of the OpenID provider providerARN may
// assume the role: an Allow statement matches it and no Deny statement does. A
// statement whose Effect is not Allow is a Deny. A stored Allow that
// ParseTrustPolicy describes as granting nothing is not counted.
//
// A condition key reads only the entry of values named exactly as the key is
// without its prefix, so jwt:groups reads "groups" and sts:DurationSeconds
// reads "DurationSeconds". Claims and server data share this map, so the caller
// must not let a token claim supply DurationSeconds, SourceIp, CurrentTime or
// SecureTransport.
func (p TrustPolicy) IsAllowed(providerARN string, values map[string][]string) bool {
	allowed := false
	for _, s := range p.Statements {
		if s.Effect == Allow {
			allowed = allowed || p.unsupported == nil && s.appliesTo(Allow, providerARN, values)
		} else if s.appliesTo(Deny, providerARN, values) {
			return false
		}
	}
	return allowed
}

// FederatedProviders returns the provider ARNs the statements name, sorted.
func (p TrustPolicy) FederatedProviders() []string {
	providers := set.NewStringSet()
	for _, s := range p.Statements {
		providers = providers.Union(s.Principal.Federated)
	}
	return providers.ToSlice()
}
