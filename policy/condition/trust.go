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

package condition

import (
	"fmt"
	"regexp"
	"strings"
)

// trustKeys are the keys a role trust policy takes besides the token claims.
// No user or session exists yet when a role is assumed with a web identity, so
// the keys describing one are left out.
var trustKeys = map[KeyName]bool{
	STSDurationSeconds: true,
	AWSSourceIP:        true,
	AWSCurrentTime:     true,
	AWSSecureTransport: true,
}

// claimName excludes "/", which elsewhere starts a key's variable.
var claimName = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)

func parseTrustKey(s string) (Key, error) {
	name := KeyName(s)
	claim, isClaim := strings.CutPrefix(s, "jwt:")
	if trustKeys[name] || isClaim && claimName.MatchString(claim) {
		return Key{name: name, exact: true}, nil
	}
	return Key{}, fmt.Errorf("invalid condition key '%v' in a trust policy", s)
}

// ParseTrustFunctions decodes the Condition of a role trust statement. Its
// keys are sts:DurationSeconds, aws:SourceIp, aws:CurrentTime,
// aws:SecureTransport and jwt:<claim>, which tests the identity token's claim
// of that name. Testing any claim is an AIStor extension. Every key reads only
// the value of exactly its name.
func ParseTrustFunctions(data []byte) (Functions, error) {
	return parseFunctions(data, parseTrustKey)
}
