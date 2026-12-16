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
	"bytes"
	"encoding/binary"
	"strings"
	"sync"

	"github.com/minio/pkg/v3/policy/condition"
	"github.com/zeebo/xxh3"
)

// Statement - iam policy statement.
type Statement struct {
	SID          ID                  `json:"Sid,omitempty"`
	Effect       Effect              `json:"Effect"`
	Actions      ActionSet           `json:"Action,omitempty"`
	NotActions   ActionSet           `json:"NotAction,omitempty"`
	Resources    ResourceSet         `json:"Resource,omitempty"`
	NotResources ResourceSet         `json:"NotResource,omitempty"`
	Conditions   condition.Functions `json:"Condition,omitempty"`

	// Namespace classification, filled in by Policy.updateActionIndex and
	// cached because recomputing it per evaluation is expensive. Zero means
	// "not classified yet". Replacing Actions on a statement already held by a
	// parsed policy leaves this stale, and the namespace decides whether
	// Resources are matched at all, so call Policy.Reindex after such a change.
	class statementClass
}

// smallBufPool should always return a non-nil *bytes.Buffer
var smallBufPool = sync.Pool{
	New: func() interface{} { return &bytes.Buffer{} },
}

// IsAllowed - checks given policy args is allowed to continue the Rest API.
func (statement Statement) IsAllowed(args Args) bool {
	return statement.IsAllowedPtr(&args)
}

// buildRequestResource is called once per request and its result passed down,
// because every statement of every policy matches against the same string and
// rebuilding it per statement dominated allocation on the authorization path.
func buildRequestResource(args *Args) string {
	buf := smallBufPool.Get().(*bytes.Buffer)
	defer smallBufPool.Put(buf)
	buf.Reset()
	buf.WriteString(args.BucketName)
	if args.ObjectName != "" {
		if !strings.HasPrefix(args.ObjectName, "/") {
			buf.WriteByte('/')
		}
		buf.WriteString(args.ObjectName)
	} else {
		buf.WriteByte('/')
	}
	return buf.String()
}

// IsAllowedPtr - checks given policy args is allowed to continue the Rest API.
func (statement Statement) IsAllowedPtr(args *Args) bool {
	return statement.isAllowedFor(args, buildRequestResource(args))
}

// isAllowedFor is IsAllowedPtr with the request resource string supplied by the
// caller.
func (statement Statement) isAllowedFor(args *Args, resource string) bool {
	check := func() bool {
		if (!statement.Actions.Match(args.Action) && !statement.Actions.IsEmpty()) ||
			statement.NotActions.Match(args.Action) {
			return false
		}
		if statement.Effect == Allow && !statement.Actions.allowsNamedOnly(args.Action) {
			return false
		}

		class := statement.classify()
		// A wildcard such as admin:* also names other admin actions, which a
		// KMS key Resource does not scope.
		_, adminKMSKeyRequest := adminKMSKeyActions[AdminAction(args.Action)]
		adminKMSKey := adminKMSKeyRequest && class.has(classAdminKMSKey)

		if class.has(classTable) && !TableAction(args.Action).IsValid() && !isTableResourceString(resource) {
			// A tables action implies the S3 data actions Iceberg uses on table
			// files (s3tables:GetTableData implies s3:GetObject). The server
			// presents a warehouse object in tables form, so an implied Allow
			// never reaches an ordinary bucket, while an S3 action the statement
			// names itself matches the request as it is. A Deny matches the
			// object's tables form, so denying a table still denies its files.
			switch {
			case statement.Effect == Allow && !statement.Actions.matchesNamed(args.Action):
				return false
			case statement.Effect == Deny:
				if args.BucketName == "" || args.ObjectName == "" {
					return false
				}
				objectName := args.ObjectName
				if idx := strings.IndexByte(objectName, '/'); idx >= 0 {
					objectName = objectName[:idx]
				}
				resource = "bucket/" + args.BucketName + "/table/" + objectName
				if !isTableResourceString(resource) {
					return false
				}
			}
		}

		if class.has(classKMS) || adminKMSKey {
			// An admin KMS key statement scoped by NotResource alone still
			// matches it below.
			noResources := len(statement.Resources) == 0 && (class.has(classKMS) || len(statement.NotResources) == 0)
			if resource == "/" && statement.Effect == Deny && (len(statement.Resources) > 0 || len(statement.NotResources) > 0) {
				// A Deny scoped to keys refuses the request that names one of
				// them, not the check of the action alone.
				return false
			}
			if resource == "/" || noResources {
				// In previous MinIO versions, KMS statements ignored Resources, so if len(statement.Resources) == 0,
				// allow backward compatibility by not trying to Match.

				// When resource is "/", this allows evaluating KMS statements while explicitly excluding Resource,
				// by passing Args with empty BucketName and ObjectName. This is useful when doing a
				// two-phase authorization of a request.
				return evaluateConditions(statement.Effect, statement.Conditions, args.ConditionValues)
			}
		}

		// Admin actions that do not operate on a bucket resource
		// skip resource matching entirely. For the small set of
		// bucket-scoped admin actions (e.g. SetBucketQuota),
		// resource matching is enforced when Resources are present.
		ignoreResourceMatch := class.has(classSTS) ||
			(class.has(classAdmin) && !class.has(classAdminResource) && !adminKMSKey)

		if !ignoreResourceMatch && len(statement.Resources) > 0 && !matchRequestResource(statement.Resources, args, resource) {
			return false
		}

		if !ignoreResourceMatch && len(statement.NotResources) > 0 && matchRequestResource(statement.NotResources, args, resource) {
			return false
		}

		return evaluateConditions(statement.Effect, statement.Conditions, args.ConditionValues)
	}

	return statement.Effect.IsAllowed(check())
}

// matchRequestResource matches resource against set, and a bucket-level request
// also against the bare bucket name. AWS names a bucket arn:aws:s3:::bucket, with
// no trailing slash, so a pattern such as "prod-?" or "*-1" must match bucket
// "prod-1", although neither matches the "prod-1/" form in resource. That form
// stays because existing policies rely on "bucket/*" covering the bucket itself.
// A pattern without a wildcard, or ending in "*", decides the same on both forms,
// so only the others are matched twice.
func matchRequestResource(set ResourceSet, args *Args, resource string) bool {
	bucketLevel := args.ObjectName == "" && args.BucketName != ""
	for r := range set {
		if r.Match(resource, args.ConditionValues) {
			return true
		}
		if bucketLevel && !strings.HasSuffix(r.Pattern, "*") && strings.ContainsAny(r.Pattern, "*?") &&
			r.Match(args.BucketName, args.ConditionValues) {
			return true
		}
	}
	return false
}

// evaluateConditions evaluates a statement's conditions. A key carrying a
// suffix it does not take, which only a policy stored before validation refused
// it can hold, cannot be checked: the statement fails closed, an Allow never
// granting and a Deny always applying.
func evaluateConditions(effect Effect, conditions condition.Functions, values map[string][]string) bool {
	if !conditions.VariablesAllowed() {
		return effect == Deny
	}
	return conditions.Evaluate(values)
}

// validateActionTypes rejects statements that mix actions from
// different namespaces (e.g. s3 + admin, admin + sts). Each
// statement must contain actions from exactly one namespace.
func (statement Statement) validateActionTypes() error {
	actions := statement.Actions
	if len(actions) == 0 {
		actions = statement.NotActions
	}
	var hasS3, hasAdmin, hasSTS, hasKMS, hasTable, hasVectors, hasMemory, hasFiles bool
	for action := range actions {
		switch {
		case AdminAction(action).IsValid():
			hasAdmin = true
		case STSAction(action).IsValid():
			hasSTS = true
		case KMSAction(action).IsValid():
			hasKMS = true
		case TableAction(action).IsValid():
			hasTable = true
		case VectorsAction(action).IsValid():
			hasVectors = true
		case MemoryAction(action).IsValid():
			hasMemory = true
		case FilesAction(action).IsValid():
			hasFiles = true
		default:
			hasS3 = true
		}
	}
	count := 0
	for _, b := range []bool{hasS3, hasAdmin, hasSTS, hasKMS, hasTable, hasVectors, hasMemory, hasFiles} {
		if b {
			count++
		}
	}
	if count > 1 {
		return Errorf("mixing action types in the same statement is not allowed")
	}
	return nil
}

// statementClass records which action namespaces a statement's actions belong
// to. Statements are validated to carry actions from a single namespace, but
// this is a bit set so that a policy predating that rule classifies exactly as
// the individual predicates did.
type statementClass uint8

const (
	classAdmin statementClass = 1 << iota
	classSTS
	classKMS
	classTable
	// classAdminResource marks an admin action that is scoped to a bucket.
	classAdminResource
	// classAdminKMSKey marks an admin action on one KMS key in a statement
	// that names KMS key resources, which it is then matched against as a
	// kms: action is.
	classAdminKMSKey
	// classKnown distinguishes a computed classification from the zero value.
	// A plain S3 statement belongs to none of the namespaces above, so without
	// it "no namespace" and "not computed" would be the same value.
	classKnown
)

func (c statementClass) has(f statementClass) bool { return c&f != 0 }

// classify reports the statement's namespaces, using the value cached at parse
// time when there is one and deriving it on the spot otherwise — slower, never
// wrong.
func (statement Statement) classify() statementClass {
	if statement.class != 0 {
		return statement.class
	}
	return statement.computeClass()
}

// computeClass walks the action set once.
func (statement Statement) computeClass() statementClass {
	c := classKnown
	for action := range statement.Actions {
		if AdminAction(action).IsValid() {
			c |= classAdmin
		}
		if AdminAction(action).HasResource() {
			c |= classAdminResource
		}
		if isAdminKMSKeyAction(action) && statement.hasKMSResource() {
			c |= classAdminKMSKey
		}
		if STSAction(action).IsValid() {
			c |= classSTS
		}
		if KMSAction(action).IsValid() {
			c |= classKMS
		}
		if TableAction(action).IsValid() {
			c |= classTable
		}
	}
	return c
}

// adminKMSKeyActions are the admin actions on one KMS key, which a request
// names as a kms: action names its key.
var adminKMSKeyActions = map[AdminAction]struct{}{
	KMSCreateKeyAdminAction: {},
	KMSKeyStatusAdminAction: {},
}

// isAdminKMSKeyAction reports whether the action, a wildcard pattern included,
// matches an admin action on one KMS key.
func isAdminKMSKeyAction(action Action) bool {
	for a := range adminKMSKeyActions {
		if action.Match(Action(a)) {
			return true
		}
	}
	return false
}

// hasKMSResource reports whether the statement's Resource or NotResource names
// a KMS key (arn:minio:kms:::).
func (statement Statement) hasKMSResource() bool {
	for _, set := range []ResourceSet{statement.Resources, statement.NotResources} {
		for r := range set {
			if r.Type == ResourceARNKMS {
				return true
			}
		}
	}
	return false
}

func (statement Statement) isAdmin() bool {
	for action := range statement.Actions {
		if AdminAction(action).IsValid() {
			return true
		}
	}
	return false
}

// hasAdminResource reports whether any action in this statement is a
// bucket-scoped admin action (as declared by AdminActionsWithResource).
func (statement Statement) hasAdminResource() bool {
	for action := range statement.Actions {
		if AdminAction(action).HasResource() {
			return true
		}
	}
	return false
}

func (statement Statement) isSTS() bool {
	for action := range statement.Actions {
		if STSAction(action).IsValid() {
			return true
		}
	}
	return false
}

func (statement Statement) isKMS() bool {
	for action := range statement.Actions {
		if KMSAction(action).IsValid() {
			return true
		}
	}
	return false
}

func (statement Statement) isTable() bool {
	for action := range statement.Actions {
		if TableAction(action).IsValid() {
			return true
		}
	}
	return false
}

func (statement Statement) isVectors() bool {
	for action := range statement.Actions {
		if VectorsAction(action).IsValid() {
			return true
		}
	}
	return false
}

func (statement Statement) isMemory() bool {
	for action := range statement.Actions {
		if MemoryAction(action).IsValid() {
			return true
		}
	}
	return false
}

func (statement Statement) isFiles() bool {
	for action := range statement.Actions {
		if FilesAction(action).IsValid() {
			return true
		}
	}
	return false
}

// isValid - checks whether statement is valid or not.
func (statement Statement) isValid() error {
	if !statement.Effect.IsValid() {
		return Errorf("invalid Effect %v", statement.Effect)
	}

	if len(statement.Actions) == 0 && len(statement.NotActions) == 0 {
		return Errorf("Action must not be empty")
	}

	if len(statement.Actions) > 0 && len(statement.NotActions) > 0 {
		return Errorf("Action and NotAction cannot be specified in the same statement")
	}

	if err := statement.validateActionTypes(); err != nil {
		return err
	}

	if statement.isAdmin() {
		return statement.validateAdmin(false)
	}

	if statement.isSTS() {
		if err := statement.Actions.ValidateSTS(); err != nil {
			return err
		}
		for action := range statement.Actions {
			keys := statement.Conditions.Keys()
			keyDiff := keys.Difference(actionKeys(action, stsActionConditionKeyMap))
			if !keyDiff.IsEmpty() {
				return Errorf("unsupported condition keys '%v' used for action '%v'", keyDiff, action)
			}
		}
		return nil
	}

	if statement.isKMS() {
		if err := statement.Actions.ValidateKMS(); err != nil {
			return err
		}
		if err := statement.Resources.ValidateKMS(); err != nil {
			return err
		}
		if err := statement.NotResources.ValidateKMS(); err != nil {
			return err
		}
		return nil
	}

	if statement.isTable() {
		if err := statement.Actions.ValidateTable(); err != nil {
			return err
		}
		for action := range statement.Actions {
			keys := statement.Conditions.Keys()
			keyDiff := keys.Difference(actionKeys(action, tableActionConditionKeyMap))
			if !keyDiff.IsEmpty() {
				return Errorf("unsupported condition keys '%v' used for action '%v'", keyDiff, action)
			}
		}

		if len(statement.Resources) == 0 && len(statement.NotResources) == 0 {
			return Errorf("Resource must not be empty")
		}

		if len(statement.Resources) > 0 && len(statement.NotResources) > 0 {
			return Errorf("Resource and NotResource cannot be specified in the same statement")
		}

		if err := statement.Resources.ValidateTable(); err != nil {
			return err
		}

		if err := statement.NotResources.ValidateTable(); err != nil {
			return err
		}

		for action := range statement.Actions {
			if len(statement.Resources) > 0 && !statement.Resources.ObjectResourceExists() && !statement.Resources.BucketResourceExists() {
				return Errorf("unsupported Resource found %v for action %v", statement.Resources, action)
			}
			if len(statement.NotResources) > 0 && !statement.NotResources.ObjectResourceExists() && !statement.NotResources.BucketResourceExists() {
				return Errorf("unsupported NotResource found %v for action %v", statement.NotResources, action)
			}
		}

		return nil
	}

	if statement.isVectors() {
		if err := statement.Actions.ValidateVectors(); err != nil {
			return err
		}
		for action := range statement.Actions {
			keys := statement.Conditions.Keys()
			keyDiff := keys.Difference(actionKeys(action, VectorsActionConditionKeyMap))
			if !keyDiff.IsEmpty() {
				return Errorf("unsupported condition keys '%v' used for action '%v'", keyDiff, action)
			}
		}

		if len(statement.Resources) == 0 && len(statement.NotResources) == 0 {
			return Errorf("Resource must not be empty")
		}

		if len(statement.Resources) > 0 && len(statement.NotResources) > 0 {
			return Errorf("Resource and NotResource cannot be specified in the same statement")
		}

		if err := statement.Resources.ValidateVectors(); err != nil {
			return err
		}

		if err := statement.NotResources.ValidateVectors(); err != nil {
			return err
		}

		for action := range statement.Actions {
			if len(statement.Resources) > 0 && !statement.Resources.ObjectResourceExists() && !statement.Resources.BucketResourceExists() {
				return Errorf("unsupported Resource found %v for action %v", statement.Resources, action)
			}
			if len(statement.NotResources) > 0 && !statement.NotResources.ObjectResourceExists() && !statement.NotResources.BucketResourceExists() {
				return Errorf("unsupported NotResource found %v for action %v", statement.NotResources, action)
			}
		}

		return nil
	}

	if statement.isMemory() {
		if err := statement.Actions.ValidateMemory(); err != nil {
			return err
		}
		for action := range statement.Actions {
			keys := statement.Conditions.Keys()
			keyDiff := keys.Difference(actionKeys(action, MemoryActionConditionKeyMap))
			if !keyDiff.IsEmpty() {
				return Errorf("unsupported condition keys '%v' used for action '%v'", keyDiff, action)
			}
		}

		if len(statement.Resources) == 0 && len(statement.NotResources) == 0 {
			return Errorf("Resource must not be empty")
		}

		if len(statement.Resources) > 0 && len(statement.NotResources) > 0 {
			return Errorf("Resource and NotResource cannot be specified in the same statement")
		}

		if err := statement.Resources.ValidateMemory(); err != nil {
			return err
		}

		if err := statement.NotResources.ValidateMemory(); err != nil {
			return err
		}

		for action := range statement.Actions {
			if len(statement.Resources) > 0 && !statement.Resources.ObjectResourceExists() && !statement.Resources.BucketResourceExists() {
				return Errorf("unsupported Resource found %v for action %v", statement.Resources, action)
			}
			if len(statement.NotResources) > 0 && !statement.NotResources.ObjectResourceExists() && !statement.NotResources.BucketResourceExists() {
				return Errorf("unsupported NotResource found %v for action %v", statement.NotResources, action)
			}
		}

		return nil
	}

	if statement.isFiles() {
		if err := statement.Actions.ValidateFiles(); err != nil {
			return err
		}
		for action := range statement.Actions {
			keys := statement.Conditions.Keys()
			keyDiff := keys.Difference(actionKeys(action, FilesActionConditionKeyMap))
			if !keyDiff.IsEmpty() {
				return Errorf("unsupported condition keys '%v' used for action '%v'", keyDiff, action)
			}
		}

		// Files actions name no resource yet: an export is addressed by the
		// request, not by an ARN in the policy. Refuse a Resource rather than
		// ignore it, because an ignored Resource on an Allow would read as a
		// grant scoped to one export while granting every export. Refusing now
		// also leaves export-scoped ARNs free to be added later without changing
		// what an existing policy means.
		if len(statement.Resources) > 0 || len(statement.NotResources) > 0 {
			return Errorf("s3files actions do not take a Resource or NotResource")
		}

		return nil
	}

	if !statement.SID.IsValid() {
		return Errorf("invalid SID %v", statement.SID)
	}

	if len(statement.Resources) == 0 && len(statement.NotResources) == 0 {
		return Errorf("Resource must not be empty")
	}

	if len(statement.Resources) > 0 && len(statement.NotResources) > 0 {
		return Errorf("Resource and NotResource cannot be specified in the same statement")
	}

	if err := statement.Resources.ValidateS3(); err != nil {
		return err
	}

	if err := statement.NotResources.ValidateS3(); err != nil {
		return err
	}

	if err := statement.Actions.Validate(); err != nil {
		return err
	}

	for action := range statement.Actions {
		if len(statement.Resources) > 0 && !statement.Resources.ObjectResourceExists() && !statement.Resources.BucketResourceExists() {
			return Errorf("unsupported Resource found %v for action %v", statement.Resources, action)
		}
		if len(statement.NotResources) > 0 && !statement.NotResources.ObjectResourceExists() && !statement.NotResources.BucketResourceExists() {
			return Errorf("unsupported NotResource found %v for action %v", statement.NotResources, action)
		}

		keys := statement.Conditions.Keys()
		keyDiff := keys.Difference(IAMActionConditionKeyMap.Lookup(action))
		if !keyDiff.IsEmpty() {
			return Errorf("unsupported condition keys '%v' used for action '%v'", keyDiff, action)
		}
	}

	return nil
}

// isValidStrict applies additional checks for new policies. It rejects
// admin statements that specify both Resource and NotResource, enforces
// that bucket-scoped admin actions have well-formed Resource ARNs, etc.
// Servers call this path when creating or updating policies; the
// permissive isValid path is used when loading existing policies.
func (statement Statement) isValidStrict() error {
	if !statement.Effect.IsValid() {
		return Errorf("invalid Effect %v", statement.Effect)
	}

	if len(statement.Actions) == 0 && len(statement.NotActions) == 0 {
		return Errorf("Action must not be empty")
	}

	if len(statement.Actions) > 0 && len(statement.NotActions) > 0 {
		return Errorf("Action and NotAction cannot be specified in the same statement")
	}

	if err := statement.validateActionTypes(); err != nil {
		return err
	}

	if err := statement.Conditions.CheckVariables(); err != nil {
		return Errorf("%w", err)
	}

	// Applies to every action type: a bare ARN prefix names no resource, so a
	// statement carrying one is inert — an Allow grants nothing and a Deny
	// never fires. Existing policies keep loading through isValid; a new one
	// must not be written.
	if err := statement.Resources.ValidateStrict(); err != nil {
		return err
	}
	if err := statement.NotResources.ValidateStrict(); err != nil {
		return err
	}

	if statement.isAdmin() {
		return statement.validateAdmin(true)
	}

	// For non-admin types, delegate to the standard path which
	// already enforces Resource/NotResource conflicts.
	return statement.isValid()
}

// validateAdmin validates an admin statement. When strict is true,
// Resource and NotResource in the same statement is rejected, and
// Resources on bucket-scoped actions are validated as S3 ARNs.
func (statement Statement) validateAdmin(strict bool) error {
	if err := statement.Actions.ValidateAdmin(); err != nil {
		return err
	}
	for action := range statement.Actions {
		keys := statement.Conditions.Keys()
		keyDiff := keys.Difference(actionKeys(action, adminActionConditionKeyMap))
		if !keyDiff.IsEmpty() {
			return Errorf("unsupported condition keys '%v' used for action '%v'", keyDiff, action)
		}
	}
	if strict {
		if len(statement.Resources) > 0 && len(statement.NotResources) > 0 {
			return Errorf("Resource and NotResource cannot be specified in the same admin statement")
		}
		if len(statement.Resources) > 0 && statement.hasAdminResource() {
			if err := statement.Resources.ValidateS3(); err != nil {
				return err
			}
		}
		if len(statement.NotResources) > 0 && statement.hasAdminResource() {
			if err := statement.NotResources.ValidateS3(); err != nil {
				return err
			}
		}
	}
	return nil
}

// Validate - validates Statement is for given bucket or not.
func (statement Statement) Validate() error {
	return statement.isValid()
}

// ValidateStrict validates the statement with strict rules suitable
// for new policy creation. See isValidStrict for details.
func (statement Statement) ValidateStrict() error {
	return statement.isValidStrict()
}

// Equals checks if two statements are equal
func (statement Statement) Equals(st Statement) bool {
	if statement.Effect != st.Effect {
		return false
	}
	if !statement.Actions.Equals(st.Actions) {
		return false
	}
	if !statement.NotActions.Equals(st.NotActions) {
		return false
	}
	if !statement.Resources.Equals(st.Resources) {
		return false
	}
	if !statement.NotResources.Equals(st.NotResources) {
		return false
	}
	if !statement.Conditions.Equals(st.Conditions) {
		return false
	}
	return true
}

// Clone clones Statement structure. The clone carries no cached namespace
// classification.
func (statement Statement) Clone() Statement {
	return Statement{
		SID:          statement.SID,
		Effect:       statement.Effect,
		Actions:      statement.Actions.Clone(),
		NotActions:   statement.NotActions.Clone(),
		Resources:    statement.Resources.Clone(),
		NotResources: statement.NotResources.Clone(),
		Conditions:   statement.Conditions.Clone(),
	}
}

// NewStatement - creates new statement.
func NewStatement(sid ID, effect Effect, actionSet ActionSet, resourceSet ResourceSet, conditions condition.Functions) Statement {
	return Statement{
		SID:        sid,
		Effect:     effect,
		Actions:    actionSet,
		Resources:  resourceSet,
		Conditions: conditions,
	}
}

// NewStatementWithNotResource - creates new statement with NotAction.
func NewStatementWithNotResource(sid ID, effect Effect, actions ActionSet, notResources ResourceSet, conditions condition.Functions) Statement {
	return Statement{
		SID:          sid,
		Effect:       effect,
		Actions:      actions,
		NotResources: notResources,
		Conditions:   conditions,
	}
}

// NewStatementWithNotAction - creates new statement with NotAction.
func NewStatementWithNotAction(sid ID, effect Effect, notActions ActionSet, resources ResourceSet, conditions condition.Functions) Statement {
	return Statement{
		SID:        sid,
		Effect:     effect,
		NotActions: notActions,
		Resources:  resources,
		Conditions: conditions,
	}
}

// Equals checks if two statements are equal
func (statement Statement) hash(seed uint64) [16]byte {
	// Order independent xor.
	xorTo := func(dst *xxh3.Uint128, v xxh3.Uint128) {
		dst.Lo ^= v.Lo
		dst.Hi ^= v.Hi
	}
	// Add value with seed.
	xorInt := func(dst *xxh3.Uint128, n int, seed uint64) {
		var tmp [8]byte
		binary.LittleEndian.PutUint64(tmp[:], uint64(n))
		xorTo(dst, xxh3.Hash128Seed(tmp[:], seed))
	}

	h := xxh3.HashString128Seed(string(statement.Effect), seed)

	xorInt(&h, len(statement.Actions), seed+1)
	for action := range statement.Actions {
		xorTo(&h, xxh3.HashString128Seed(string(action), seed+2))
	}

	xorInt(&h, len(statement.NotActions), seed+3)
	for action := range statement.NotActions {
		xorTo(&h, xxh3.HashString128Seed(string(action), seed+4))
	}

	xorInt(&h, len(statement.Resources), seed+5)
	for res := range statement.Resources {
		xorTo(&h, xxh3.HashString128Seed(res.Pattern+res.Type.String(), seed+6))
	}

	xorInt(&h, len(statement.NotResources), seed+9)
	for res := range statement.NotResources {
		xorTo(&h, xxh3.HashString128Seed(res.Pattern+res.Type.String(), seed+10))
	}

	xorInt(&h, len(statement.Conditions), seed+7)
	for _, cond := range statement.Conditions {
		xorTo(&h, xxh3.HashString128Seed(cond.String(), seed+8))
	}
	return h.Bytes()
}

// actionKeys returns the condition keys a namespace's map allows for action. A
// wildcard action such as "*" has no entry of its own and spans namespaces, so
// it allows every key of every action it matches.
func actionKeys(action Action, namespace map[Action]condition.KeySet) condition.KeySet {
	if keys, ok := namespace[action]; ok {
		return keys
	}
	if !strings.ContainsAny(string(action), "*?") {
		return condition.NewKeySet()
	}
	keys := condition.NewKeySet()
	if action.IsValid() {
		keys = IAMActionConditionKeyMap.Lookup(action)
	}
	for _, m := range []map[Action]condition.KeySet{
		stsActionConditionKeyMap, tableActionConditionKeyMap, VectorsActionConditionKeyMap,
		MemoryActionConditionKeyMap, FilesActionConditionKeyMap, adminActionConditionKeyMap,
	} {
		for act, ks := range m {
			if action.Match(act) {
				keys.Merge(ks)
			}
		}
	}
	return keys
}
