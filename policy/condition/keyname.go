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
	"fmt"
	"sort"
	"strings"
)

// KeyName - conditional key which is used to fetch values for any condition.
// Refer https://docs.aws.amazon.com/IAM/latest/UserGuide/list_s3.html
// for more information about available condition keys.
type KeyName string

// adminKeyPrefix is the service prefix of the keys that describe an admin API
// request, such as admin:PolicyName. The server sets their values itself, so a
// policy may use them on admin actions only, and no request header supplies
// them.
const adminKeyPrefix = "admin"

// Prefixes to trim from key names.
var toTrim = map[string]bool{
	"aws":          true,
	"jwt":          true,
	"ldap":         true,
	"sts":          true,
	"svc":          true,
	"s3":           true,
	"s3tables":     true,
	"memory":       true,
	adminKeyPrefix: true,
}

// untrimmedKeys read the request value named by their whole key, prefix
// included, because trimming would collide with a key that carries a
// different value. Within an STS call aws:SourceIdentity is the calling
// session's source identity and sts:SourceIdentity the one the new session
// will carry.
var untrimmedKeys = map[KeyName]bool{
	STSSourceIdentity: true,
}

// Name - returns the key name with its service prefix stripped, so a key reads
// the request value of the same name. The prefixes that are stripped are the
// keys of toTrim; a service missing from there keeps its whole name and reads a
// value nothing populates. A key in untrimmedKeys keeps its whole name too.
func (key KeyName) Name() string {
	idx := strings.IndexByte(string(key), ':')
	if idx == -1 || !toTrim[string(key[:idx])] || untrimmedKeys[key] {
		return string(key)
	}
	return string(key[idx+1:])
}

// variableKeys are the keys that take a /<variable> suffix naming the tag they
// test, as in s3:ExistingObjectTag/<tag>. Every other key names one value.
var variableKeys = map[KeyName]bool{
	ExistingObjectTag:    true,
	RequestObjectTag:     true,
	S3TablesWarehouseTag: true,
	S3TablesTableTag:     true,
	AWSRequestTag:        true,
	AWSResourceTag:       true,
	S3BucketTag:          true,
}

func variableKeyNames() []string {
	names := make([]string, 0, len(variableKeys))
	for name := range variableKeys {
		names = append(names, string(name))
	}
	sort.Strings(names)
	return names
}

// TakesVariable reports whether key may carry a /<variable> suffix.
func (key KeyName) TakesVariable() bool {
	return variableKeys[key]
}

// IsAdmin reports whether key describes an admin API request.
func (key KeyName) IsAdmin() bool {
	return strings.HasPrefix(string(key), adminKeyPrefix+":")
}

// VarName - returns variable key name, such as "${aws:username}"
func (key KeyName) VarName() string {
	return fmt.Sprintf("${%s}", key)
}

// ToKey - creates key from name.
func (key KeyName) ToKey() Key {
	return NewKey(key, "")
}

// Condition key names.
const (
	// S3TablesKMSKeyArn filters access by the AWS KMS key ARN used for S3 Tables encryption.
	S3TablesKMSKeyArn KeyName = "s3tables:KMSKeyArn"

	// S3TablesSSEAlgorithm filters access by the server-side encryption algorithm for S3 Tables.
	S3TablesSSEAlgorithm KeyName = "s3tables:SSEAlgorithm"

	// S3TablesNamespace filters access by the namespace within an S3 Tables bucket.
	S3TablesNamespace KeyName = "s3tables:namespace"

	// S3TablesTableName filters access by the S3 Tables table name within a namespace.
	S3TablesTableName KeyName = "s3tables:tableName"

	// S3TablesViewName filters access by the S3 Tables view name within a namespace.
	S3TablesViewName KeyName = "s3tables:viewName"

	// S3TablesFunctionName filters access by the S3 Tables function name within a namespace.
	S3TablesFunctionName KeyName = "s3tables:functionName"

	// S3TablesRegisterLocation filters access by the metadata location for table/view registration.
	S3TablesRegisterLocation KeyName = "s3tables:registerLocation"

	// S3TablesWarehouseTag filters access by tags on the table warehouse.
	S3TablesWarehouseTag KeyName = "s3tables:WarehouseTag"

	// S3TablesTableTag filters access by tags on the table.
	S3TablesTableTag KeyName = "s3tables:TableTag"

	// S3XAmzCopySource - key representing x-amz-copy-source HTTP header applicable to PutObject API only.
	S3XAmzCopySource KeyName = "s3:x-amz-copy-source"

	// S3XAmzServerSideEncryption - key representing x-amz-server-side-encryption HTTP header applicable
	// to PutObject API only.
	S3XAmzServerSideEncryption KeyName = "s3:x-amz-server-side-encryption"

	// S3XAmzServerSideEncryptionCustomerAlgorithm - key representing
	// x-amz-server-side-encryption-customer-algorithm HTTP header applicable to PutObject API only.
	S3XAmzServerSideEncryptionCustomerAlgorithm KeyName = "s3:x-amz-server-side-encryption-customer-algorithm"

	// S3XAmzMetadataDirective - key representing x-amz-metadata-directive HTTP header applicable to
	// PutObject API only.
	S3XAmzMetadataDirective KeyName = "s3:x-amz-metadata-directive"

	// S3XAmzContentSha256 - set a static content-sha256 for all calls for a given action.
	S3XAmzContentSha256 KeyName = "s3:x-amz-content-sha256"

	// S3XAmzStorageClass - key representing x-amz-storage-class HTTP header applicable to PutObject API
	// only.
	S3XAmzStorageClass KeyName = "s3:x-amz-storage-class"

	// S3XAmzServerSideEncryptionAwsKmsKeyID - key representing x-amz-server-side-encryption-aws-kms-key-id
	// HTTP header for S3 API calls
	S3XAmzServerSideEncryptionAwsKmsKeyID KeyName = "s3:x-amz-server-side-encryption-aws-kms-key-id"

	// S3XAmzObjectIfMatch - key representing the x-amz-object-if-match HTTP header used by the
	// object annotation APIs (PutObjectAnnotation/DeleteObjectAnnotation) for optimistic concurrency.
	S3XAmzObjectIfMatch KeyName = "s3:x-amz-object-if-match"

	// S3XAmzAnnotationDirective - key representing the x-amz-annotation-directive HTTP header
	// of CopyObject, which controls whether annotations are copied (COPY) or excluded (EXCLUDE).
	S3XAmzAnnotationDirective KeyName = "s3:x-amz-annotation-directive"

	// S3LocationConstraint - key representing LocationConstraint XML tag of CreateBucket API only.
	S3LocationConstraint KeyName = "s3:LocationConstraint"

	// S3Prefix - key representing prefix query parameter of ListBucket API only.
	S3Prefix KeyName = "s3:prefix"

	// S3Delimiter - key representing delimiter query parameter of ListBucket API only.
	S3Delimiter KeyName = "s3:delimiter"

	// MemoryPrefix - key representing the prefix query parameter of the AIStor
	// Memory list and search APIs. It scopes enumeration within a cortex, which
	// a resource ARN cannot express: a list names a query, not a record, so
	// putting the prefix in the resource path would make one ARN mean a single
	// record under a read action and a set of siblings under a list action.
	//
	// memory:Search takes it for the same reason and depends on it more, since
	// search returns object content: without the key its grant has only two
	// states, none or the whole cortex.
	MemoryPrefix KeyName = "memory:prefix"

	// MemoryMaxKeys - key representing the limit query parameter of the AIStor
	// Memory list APIs only. It caps a single page, bounding what one request
	// can enumerate.
	MemoryMaxKeys KeyName = "memory:max-keys"

	// S3VersionID - Enables you to limit the permission for the
	// s3:PutObjectVersionTagging action to a specific object version.
	S3VersionID KeyName = "s3:versionid"

	// S3MaxKeys - key representing max-keys query parameter of ListBucket API only.
	S3MaxKeys KeyName = "s3:max-keys"

	// S3ObjectLockRemainingRetentionDays - key representing object-lock-remaining-retention-days
	// Enables enforcement of an object relative to the remaining retention days, you can set
	// minimum and maximum allowable retention periods for a bucket using a bucket policy.
	// This key are specific for s3:PutObjectRetention API.
	S3ObjectLockRemainingRetentionDays KeyName = "s3:object-lock-remaining-retention-days"

	// S3ObjectLockMode - key representing object-lock-mode
	// Enables enforcement of the specified object retention mode
	S3ObjectLockMode KeyName = "s3:object-lock-mode"

	// S3ObjectLockRetainUntilDate - key representing object-lock-retain-util-date
	// Enables enforcement of a specific retain-until-date
	S3ObjectLockRetainUntilDate KeyName = "s3:object-lock-retain-until-date"

	// S3ObjectLockLegalHold - key representing object-local-legal-hold
	// Enables enforcement of the specified object legal hold status
	S3ObjectLockLegalHold KeyName = "s3:object-lock-legal-hold"

	// AWSReferer - key representing Referer header of any API.
	AWSReferer KeyName = "aws:Referer"

	// AWSSourceIP - key representing client's IP address (not intermittent proxies) of any API.
	AWSSourceIP KeyName = "aws:SourceIp"

	// AWSUserAgent - key representing UserAgent header for any API.
	AWSUserAgent KeyName = "aws:UserAgent"

	// AWSSecureTransport - key representing if the clients request is authenticated or not.
	AWSSecureTransport KeyName = "aws:SecureTransport"

	// AWSCurrentTime - key representing the current time.
	AWSCurrentTime KeyName = "aws:CurrentTime"

	// AWSEpochTime - key representing the current epoch time.
	AWSEpochTime KeyName = "aws:EpochTime"

	// AWSPrincipalType - user principal type currently supported values are "User" and "Anonymous".
	AWSPrincipalType KeyName = "aws:principaltype"

	// AWSUserID - user unique ID, in MinIO this value is same as your user Access Key.
	AWSUserID KeyName = "aws:userid"

	// AWSUsername - user friendly name, in MinIO this value is same as your user Access Key.
	AWSUsername KeyName = "aws:username"

	// AWSGroups - groups for any authenticating Access Key.
	AWSGroups KeyName = "aws:groups"

	// AWSSourceIdentity - the source identity of the session that signed the
	// request, set when the session was assumed and fixed for its lifetime.
	AWSSourceIdentity KeyName = "aws:SourceIdentity"

	// AWSTokenIssueTime - the time the STS session that signed the request was
	// issued, absent on long-term credentials.
	AWSTokenIssueTime KeyName = "aws:TokenIssueTime"

	// AWSRequestTag filters a tagging request by the value it sets for one
	// tag key, as in aws:RequestTag/<key>.
	AWSRequestTag KeyName = "aws:RequestTag"

	// AWSTagKeys filters a tagging request by the tag keys it sets or removes.
	AWSTagKeys KeyName = "aws:TagKeys"

	// AWSResourceTag filters access by the value of one tag on the bucket the
	// request acts on, or holds the object it acts on, as in
	// aws:ResourceTag/<key>.
	AWSResourceTag KeyName = "aws:ResourceTag"

	// S3BucketTag filters access by the value of one tag on the bucket the
	// request is authorized against, as in s3:BucketTag/<key>.
	S3BucketTag KeyName = "s3:BucketTag"

	// S3SignatureVersion - identifies the version of AWS Signature that you want to support for authenticated requests.
	S3SignatureVersion KeyName = "s3:signatureversion"

	// S3SignatureAge - identifies the maximum age of presgiend URL allowed
	S3SignatureAge KeyName = "s3:signatureAge"

	// S3AuthType - optionally use this condition key to restrict incoming requests to use a specific authentication method.
	S3AuthType KeyName = "s3:authType"

	// S3ExpressSessionMode - optionally use this condition key to control who can create a ReadWrite or ReadOnly session.
	S3ExpressSessionMode = "s3express:SessionMode"

	// Refer https://docs.aws.amazon.com/AmazonS3/latest/userguide/tagging-and-policies.html
	ExistingObjectTag    KeyName = "s3:ExistingObjectTag"
	RequestObjectTagKeys KeyName = "s3:RequestObjectTagKeys"
	RequestObjectTag     KeyName = "s3:RequestObjectTag"
)

// JWT claims supported substitutions.
// https://www.iana.org/assignments/jwt/jwt.xhtml#claims
const (
	// JWTSub - JWT subject claim substitution.
	JWTSub KeyName = "jwt:sub"

	// JWTIss issuer claim substitution.
	JWTIss KeyName = "jwt:iss"

	// JWTAud audience claim substitution.
	JWTAud KeyName = "jwt:aud"

	// JWTJti JWT unique identifier claim substitution.
	JWTJti KeyName = "jwt:jti"

	JWTUpn          KeyName = "jwt:upn"
	JWTName         KeyName = "jwt:name"
	JWTGroups       KeyName = "jwt:groups"
	JWTGivenName    KeyName = "jwt:given_name"
	JWTFamilyName   KeyName = "jwt:family_name"
	JWTMiddleName   KeyName = "jwt:middle_name"
	JWTNickName     KeyName = "jwt:nickname"
	JWTPrefUsername KeyName = "jwt:preferred_username"
	JWTProfile      KeyName = "jwt:profile"
	JWTPicture      KeyName = "jwt:picture"
	JWTWebsite      KeyName = "jwt:website"
	JWTEmail        KeyName = "jwt:email"
	JWTGender       KeyName = "jwt:gender"
	JWTBirthdate    KeyName = "jwt:birthdate"
	JWTPhoneNumber  KeyName = "jwt:phone_number"
	JWTAddress      KeyName = "jwt:address"
	JWTScope        KeyName = "jwt:scope"
	JWTClientID     KeyName = "jwt:client_id"
)

const (
	// LDAPUser - LDAP username, in MinIO this value is equal to your authenticating LDAP user DN.
	LDAPUser KeyName = "ldap:user"

	// LDAPUsername - LDAP username, in MinIO is the authenticated simple user.
	LDAPUsername KeyName = "ldap:username"

	// LDAPGroups - LDAP groups, in MinIO this value is equal LDAP Group DNs for the authenticating user.
	LDAPGroups KeyName = "ldap:groups"
)

const (
	// STSDurationSeconds - Duration seconds condition for STS policy
	STSDurationSeconds KeyName = "sts:DurationSeconds"

	// STSSourceIdentity - the source identity the session being assumed will
	// carry: the one requested, or the one inherited from the caller's session.
	STSSourceIdentity KeyName = "sts:SourceIdentity"

	// SVCDurationSeconds - Duration seconds condition for Admin policy
	SVCDurationSeconds KeyName = "svc:DurationSeconds"

	// AdminPolicyName - the name of the policy a policy admin action
	// (admin:CreatePolicy, admin:DeletePolicy, admin:GetPolicy) works on, so a
	// statement can grant those actions on a set of policies, for example
	// StringLike {"admin:PolicyName": ["app-*"]}.
	AdminPolicyName KeyName = "admin:PolicyName"
)

// JWTKeys - Supported JWT keys, non-exhaustive list please
// expand as new claims are standardized.
var JWTKeys = []KeyName{
	JWTSub,
	JWTIss,
	JWTAud,
	JWTJti,
	JWTName,
	JWTUpn,
	JWTGroups,
	JWTGivenName,
	JWTFamilyName,
	JWTMiddleName,
	JWTNickName,
	JWTPrefUsername,
	JWTProfile,
	JWTPicture,
	JWTWebsite,
	JWTEmail,
	JWTGender,
	JWTBirthdate,
	JWTPhoneNumber,
	JWTAddress,
	JWTScope,
	JWTClientID,
}

// AllSupportedKeys - is list of all all supported keys.
var AllSupportedKeys = []KeyName{
	S3SignatureVersion,
	S3AuthType,
	S3SignatureAge,
	S3XAmzCopySource,
	S3XAmzServerSideEncryption,
	S3XAmzServerSideEncryptionCustomerAlgorithm,
	S3XAmzMetadataDirective,
	S3XAmzStorageClass,
	S3XAmzServerSideEncryptionAwsKmsKeyID,
	S3XAmzObjectIfMatch,
	S3XAmzAnnotationDirective,
	S3XAmzContentSha256,
	S3LocationConstraint,
	S3Prefix,
	S3Delimiter,
	S3MaxKeys,
	MemoryPrefix,
	MemoryMaxKeys,
	S3VersionID,
	S3ObjectLockRemainingRetentionDays,
	S3ObjectLockMode,
	S3ObjectLockLegalHold,
	S3ObjectLockRetainUntilDate,
	S3TablesKMSKeyArn,
	S3TablesSSEAlgorithm,
	S3TablesNamespace,
	S3TablesTableName,
	S3TablesViewName,
	S3TablesFunctionName,
	S3TablesRegisterLocation,
	S3TablesWarehouseTag,
	S3TablesTableTag,
	AWSReferer,
	AWSSourceIP,
	AWSUserAgent,
	AWSSecureTransport,
	AWSCurrentTime,
	AWSEpochTime,
	AWSPrincipalType,
	AWSUserID,
	AWSUsername,
	AWSGroups,
	AWSSourceIdentity,
	AWSTokenIssueTime,
	AWSRequestTag,
	AWSTagKeys,
	AWSResourceTag,
	S3BucketTag,
	LDAPUser,
	LDAPUsername,
	LDAPGroups,
	RequestObjectTag,
	ExistingObjectTag,
	RequestObjectTagKeys,
	JWTSub,
	JWTIss,
	JWTAud,
	JWTJti,
	JWTName,
	JWTUpn,
	JWTGroups,
	JWTGivenName,
	JWTFamilyName,
	JWTMiddleName,
	JWTNickName,
	JWTPrefUsername,
	JWTProfile,
	JWTPicture,
	JWTWebsite,
	JWTEmail,
	JWTGender,
	JWTBirthdate,
	JWTPhoneNumber,
	JWTAddress,
	JWTScope,
	JWTClientID,
	STSDurationSeconds,
	STSSourceIdentity,
	SVCDurationSeconds,
	AdminPolicyName,
}

// CommonKeys - is list of all common condition keys.
var CommonKeys = append([]KeyName{
	S3SignatureVersion,
	S3AuthType,
	S3SignatureAge,
	S3XAmzContentSha256,
	S3LocationConstraint,
	S3ExpressSessionMode,
	AWSReferer,
	AWSSourceIP,
	AWSUserAgent,
	AWSSecureTransport,
	AWSCurrentTime,
	AWSEpochTime,
	AWSPrincipalType,
	AWSUserID,
	AWSUsername,
	AWSGroups,
	AWSSourceIdentity,
	AWSTokenIssueTime,
	LDAPUser,
	LDAPUsername,
	LDAPGroups,
}, JWTKeys...)

// CommonKeysMap is a lookup of CommonKeys.
var CommonKeysMap map[KeyName]bool

func init() {
	CommonKeysMap = make(map[KeyName]bool, len(CommonKeys))
	for _, key := range CommonKeys {
		CommonKeysMap[key] = true
	}
}

// CommonAdminKeys are the condition keys every admin action takes: they
// describe the request and its principal, not what the action works on.
var CommonAdminKeys = append([]KeyName{
	AWSReferer,
	AWSSourceIP,
	AWSUserAgent,
	AWSSecureTransport,
	AWSCurrentTime,
	AWSEpochTime,
	AWSPrincipalType,
	AWSUserID,
	AWSUsername,
	AWSGroups,
	AWSSourceIdentity,
	AWSTokenIssueTime,
	LDAPUser,
	LDAPUsername,
	LDAPGroups,
	SVCDurationSeconds,
	// Add new condition keys that describe any admin request.
}, JWTKeys...)

// AdminActionKeys are the condition keys that describe what one kind of admin
// action works on, such as the policy it names. The policy package lists which
// actions take each of them.
var AdminActionKeys = []KeyName{
	AdminPolicyName,
	// Add new condition keys that only some admin actions carry.
}

// AllSupportedAdminKeys - is list of all admin supported keys.
var AllSupportedAdminKeys = append(append([]KeyName{}, CommonAdminKeys...), AdminActionKeys...)

// AllSupportedSTSKeys is the all supported conditions for STS policies
var AllSupportedSTSKeys = []KeyName{
	AWSPrincipalType,
	AWSSecureTransport,
	STSDurationSeconds,
	STSSourceIdentity,
	AWSSourceIdentity,
	AWSTokenIssueTime,
	LDAPUser,
	AWSUserID,
	AWSGroups,
	LDAPGroups,
	LDAPUsername,
	AWSUsername,
	// Add new supported condition keys.
}
