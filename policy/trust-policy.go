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
type TrustPolicy struct {
	ID         ID               `json:"ID,omitempty"`
	Version    string           `json:"Version"`
	Statements []TrustStatement `json:"Statement"`
}

// TrustStatement is one statement of a TrustPolicy.
type TrustStatement struct {
	SID        ID                  `json:"Sid,omitempty"`
	Effect     Effect              `json:"Effect"`
	Principal  Principal           `json:"Principal"`
	Actions    ActionSet           `json:"Action"`
	Conditions condition.Functions `json:"Condition,omitempty"`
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
	return nil
}

// ParseTrustPolicy parses a stored trust policy. Only its shape and condition
// keys are checked, so a policy saved under other write rules still loads.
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
	p, err := ParseTrustPolicy(data)
	if err != nil {
		return nil, err
	}
	if err := p.validate(); err != nil {
		return nil, err
	}
	return p, nil
}

// checkTrustPolicyFields refuses keys the document must not carry, so that a
// Resource, NotPrincipal or NotAction is not silently dropped.
func checkTrustPolicyFields(data []byte) error {
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(data, &doc); err != nil {
		return Errorf("%w", err)
	}
	if err := checkKeys("a trust policy", doc, "ID", "Id", "Version", "Statement"); err != nil {
		return err
	}
	var statements []map[string]json.RawMessage
	if raw, ok := doc["Statement"]; ok {
		if err := json.Unmarshal(raw, &statements); err != nil {
			return Errorf("%w", err)
		}
	}
	for _, st := range statements {
		if err := checkKeys("a trust policy", st, "Sid", "Effect", "Principal", "Action", "Condition"); err != nil {
			return err
		}
		raw, ok := st["Principal"]
		if !ok {
			continue
		}
		var principal map[string]json.RawMessage
		if err := json.Unmarshal(raw, &principal); err != nil {
			return Errorf("Principal of a trust policy must be an object naming Federated OpenID providers")
		}
		if err := checkKeys("a trust policy Principal", principal, "Federated"); err != nil {
			return err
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
		// Providers are compared exactly, so a wildcard would leave a Deny
		// that never applies.
		name, ok := strings.CutPrefix(provider, oidcProviderARNPrefix)
		if !ok || name == "" || strings.ContainsAny(name, "*?") {
			return Errorf("Principal '%v' is not an OpenID provider ARN '%v<name>'", provider, oidcProviderARNPrefix)
		}
	}
	if len(s.Actions) != 1 || !s.Actions.Contains(Action(AssumeRoleWithWebIdentityAction)) {
		return Errorf("Action of a trust policy must be %v", AssumeRoleWithWebIdentityAction)
	}
	return nil
}

// appliesTo reports whether the statement matches a token of providerARN
// described by values. A Deny naming no provider or no action, which only a
// policy stored under other write rules can hold, fails closed and applies.
func (s TrustStatement) appliesTo(providerARN string, values map[string][]string) bool {
	deny := s.Effect == Deny
	if !s.Principal.Federated.Contains(providerARN) && (!deny || len(s.Principal.Federated) > 0) {
		return false
	}
	if !s.Actions.Match(Action(AssumeRoleWithWebIdentityAction)) && (!deny || len(s.Actions) > 0) {
		return false
	}
	return evaluateConditions(s.Effect, s.Conditions, values)
}

// IsAllowed reports whether a token of the OpenID provider providerARN may
// assume the role: an Allow statement matches it and no Deny statement does.
//
// A condition key reads the entry of values named without its prefix, so
// jwt:groups reads "groups" and sts:DurationSeconds reads "DurationSeconds".
// Claims and server data share these names, so the caller must not let a token
// claim supply a value the server sets.
func (p TrustPolicy) IsAllowed(providerARN string, values map[string][]string) bool {
	allowed := false
	for _, s := range p.Statements {
		switch s.Effect {
		case Deny:
			if s.appliesTo(providerARN, values) {
				return false
			}
		case Allow:
			allowed = allowed || s.appliesTo(providerARN, values)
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
