// Copyright (c) 2015-2025 MinIO, Inc.
//
// This file is part of MinIO Object Storage stack
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <http://www.gnu.org/licenses/>.

package policy

import (
	"github.com/minio/pkg/v3/policy/condition"
)

// TableAction - S3 Tables policy action.
type TableAction string

const (
	// S3TablesCreateNamespaceAction maps to the AWS `CreateNamespace` S3 Tables action.
	S3TablesCreateNamespaceAction TableAction = "s3tables:CreateNamespace"

	// S3TablesCreateTableAction maps to the AWS `CreateTable` S3 Tables action.
	S3TablesCreateTableAction TableAction = "s3tables:CreateTable"

	// S3TablesDeleteNamespaceAction maps to the AWS `DeleteNamespace` S3 Tables action.
	S3TablesDeleteNamespaceAction TableAction = "s3tables:DeleteNamespace"

	// S3TablesDeleteTableAction maps to the AWS `DeleteTable` S3 Tables action.
	S3TablesDeleteTableAction TableAction = "s3tables:DeleteTable"

	// S3TablesDeleteTableEncryptionAction is an AIStor extension for deleting a
	// table-level encryption configuration override.
	S3TablesDeleteTableEncryptionAction TableAction = "s3tables:DeleteTableEncryption"

	// S3TablesDeleteTablePolicyAction maps to the AWS `DeleteTablePolicy` S3 Tables action.
	S3TablesDeleteTablePolicyAction TableAction = "s3tables:DeleteTablePolicy"

	// S3TablesGetNamespaceAction maps to the AWS `GetNamespace` S3 Tables action.
	S3TablesGetNamespaceAction TableAction = "s3tables:GetNamespace"

	// S3TablesGetTableAction maps to the AWS `GetTable` S3 Tables action.
	S3TablesGetTableAction TableAction = "s3tables:GetTable"

	// S3TablesGetTableDataAction maps to the AWS `GetTableData` S3 Tables action.
	S3TablesGetTableDataAction TableAction = "s3tables:GetTableData"

	// S3TablesGetTableEncryptionAction maps to the AWS `GetTableEncryption` S3 Tables action.
	S3TablesGetTableEncryptionAction TableAction = "s3tables:GetTableEncryption"

	// S3TablesGetTableMaintenanceConfigurationAction maps to the AWS `GetTableMaintenanceConfiguration` S3 Tables action.
	S3TablesGetTableMaintenanceConfigurationAction TableAction = "s3tables:GetTableMaintenanceConfiguration"

	// S3TablesGetTableMaintenanceJobStatusAction maps to the AWS `GetTableMaintenanceJobStatus` S3 Tables action.
	S3TablesGetTableMaintenanceJobStatusAction TableAction = "s3tables:GetTableMaintenanceJobStatus"

	// S3TablesGetTableMetadataLocationAction maps to the AWS `GetTableMetadataLocation` S3 Tables action.
	S3TablesGetTableMetadataLocationAction TableAction = "s3tables:GetTableMetadataLocation"

	// S3TablesGetTablePolicyAction maps to the AWS `GetTablePolicy` S3 Tables action.
	S3TablesGetTablePolicyAction TableAction = "s3tables:GetTablePolicy"

	// S3TablesListNamespacesAction maps to the AWS `ListNamespaces` S3 Tables action.
	S3TablesListNamespacesAction TableAction = "s3tables:ListNamespaces"

	// S3TablesListTablesAction maps to the AWS `ListTables` S3 Tables action.
	S3TablesListTablesAction TableAction = "s3tables:ListTables"

	// S3TablesPutTableDataAction maps to the AWS `PutTableData` S3 Tables action.
	S3TablesPutTableDataAction TableAction = "s3tables:PutTableData"

	// S3TablesPutTableEncryptionAction maps to the AWS `PutTableEncryption` S3 Tables action.
	S3TablesPutTableEncryptionAction TableAction = "s3tables:PutTableEncryption"

	// S3TablesPutTableMaintenanceConfigurationAction maps to the AWS `PutTableMaintenanceConfiguration` S3 Tables action.
	S3TablesPutTableMaintenanceConfigurationAction TableAction = "s3tables:PutTableMaintenanceConfiguration"

	// S3TablesPutTablePolicyAction maps to the AWS `PutTablePolicy` S3 Tables action.
	S3TablesPutTablePolicyAction TableAction = "s3tables:PutTablePolicy"

	// S3TablesRegisterTableAction maps to the AWS `RegisterTable` S3 Tables action.
	S3TablesRegisterTableAction TableAction = "s3tables:RegisterTable"

	// S3TablesRenameTableAction maps to the AWS `RenameTable` S3 Tables action.
	S3TablesRenameTableAction TableAction = "s3tables:RenameTable"

	// S3TablesUpdateTableMetadataLocationAction maps to the AWS `UpdateTableMetadataLocation` S3 Tables action.
	S3TablesUpdateTableMetadataLocationAction TableAction = "s3tables:UpdateTableMetadataLocation"

	// S3TablesCreateWarehouseAction is an AIStor extension for Iceberg warehouse provisioning.
	S3TablesCreateWarehouseAction TableAction = "s3tables:CreateWarehouse"

	// S3TablesCreateTableBucketAction maps to the AWS `CreateTableBucket` S3 Tables action.
	// Prefer using S3TablesCreateWarehouseAction instead.
	S3TablesCreateTableBucketAction TableAction = "s3tables:CreateTableBucket"

	// S3TablesDeleteWarehouseAction is an AIStor extension for deleting Iceberg warehouses.
	S3TablesDeleteWarehouseAction TableAction = "s3tables:DeleteWarehouse"

	// S3TablesDeleteTableBucketAction maps to the AWS `DeleteTableBucket` S3 Tables action.
	// Prefer using S3TablesDeleteWarehouseAction instead.
	S3TablesDeleteTableBucketAction TableAction = "s3tables:DeleteTableBucket"

	// S3TablesDeleteWarehouseEncryptionAction is an AIStor extension for deleting warehouse encryption configuration.
	S3TablesDeleteWarehouseEncryptionAction TableAction = "s3tables:DeleteWarehouseEncryption"

	// S3TablesDeleteTableBucketEncryptionAction maps to the AWS `DeleteTableBucketEncryption` S3 Tables action.
	// Prefer using S3TablesDeleteWarehouseEncryptionAction instead.
	S3TablesDeleteTableBucketEncryptionAction TableAction = "s3tables:DeleteTableBucketEncryption"

	// S3TablesDeleteWarehousePolicyAction is an AIStor extension for deleting warehouse policies.
	S3TablesDeleteWarehousePolicyAction TableAction = "s3tables:DeleteWarehousePolicy"

	// S3TablesDeleteTableBucketPolicyAction maps to the AWS `DeleteTableBucketPolicy` S3 Tables action.
	// Prefer using S3TablesDeleteWarehousePolicyAction instead.
	S3TablesDeleteTableBucketPolicyAction TableAction = "s3tables:DeleteTableBucketPolicy"

	// S3TablesGetWarehouseAction is an AIStor extension for retrieving warehouse details.
	S3TablesGetWarehouseAction TableAction = "s3tables:GetWarehouse"

	// S3TablesGetTableBucketAction maps to the AWS `GetTableBucket` S3 Tables action.
	// Prefer using S3TablesGetWarehouseAction instead.
	S3TablesGetTableBucketAction TableAction = "s3tables:GetTableBucket"

	// S3TablesGetWarehouseEncryptionAction is an AIStor extension for retrieving warehouse encryption configuration.
	S3TablesGetWarehouseEncryptionAction TableAction = "s3tables:GetWarehouseEncryption"

	// S3TablesGetTableBucketEncryptionAction maps to the AWS `GetTableBucketEncryption` S3 Tables action.
	// Prefer using S3TablesGetWarehouseEncryptionAction instead.
	S3TablesGetTableBucketEncryptionAction TableAction = "s3tables:GetTableBucketEncryption"

	// S3TablesGetWarehouseMaintenanceConfigurationAction is an AIStor extension for retrieving warehouse maintenance configuration.
	S3TablesGetWarehouseMaintenanceConfigurationAction TableAction = "s3tables:GetWarehouseMaintenanceConfiguration"

	// S3TablesGetTableBucketMaintenanceConfigurationAction maps to the AWS `GetTableBucketMaintenanceConfiguration` S3 Tables action.
	// Prefer using S3TablesGetWarehouseMaintenanceConfigurationAction instead.
	S3TablesGetTableBucketMaintenanceConfigurationAction TableAction = "s3tables:GetTableBucketMaintenanceConfiguration"

	// S3TablesGetWarehousePolicyAction is an AIStor extension for retrieving warehouse policies.
	S3TablesGetWarehousePolicyAction TableAction = "s3tables:GetWarehousePolicy"

	// S3TablesGetTableBucketPolicyAction maps to the AWS `GetTableBucketPolicy` S3 Tables action.
	// Prefer using S3TablesGetWarehousePolicyAction instead.
	S3TablesGetTableBucketPolicyAction TableAction = "s3tables:GetTableBucketPolicy"

	// S3TablesListWarehousesAction is an AIStor extension for listing Iceberg warehouses.
	S3TablesListWarehousesAction TableAction = "s3tables:ListWarehouses"

	// S3TablesListTableBucketsAction maps to the AWS `ListTableBuckets` S3 Tables action.
	// Prefer using S3TablesListWarehousesAction instead.
	S3TablesListTableBucketsAction TableAction = "s3tables:ListTableBuckets"

	// S3TablesPutWarehouseEncryptionAction is an AIStor extension for setting warehouse encryption configuration.
	S3TablesPutWarehouseEncryptionAction TableAction = "s3tables:PutWarehouseEncryption"

	// S3TablesPutTableBucketEncryptionAction maps to the AWS `PutTableBucketEncryption` S3 Tables action.
	// Prefer using S3TablesPutWarehouseEncryptionAction instead.
	S3TablesPutTableBucketEncryptionAction TableAction = "s3tables:PutTableBucketEncryption"

	// S3TablesPutWarehouseMaintenanceConfigurationAction is an AIStor extension for setting warehouse maintenance configuration.
	S3TablesPutWarehouseMaintenanceConfigurationAction TableAction = "s3tables:PutWarehouseMaintenanceConfiguration"

	// S3TablesPutTableBucketMaintenanceConfigurationAction maps to the AWS `PutTableBucketMaintenanceConfiguration` S3 Tables action.
	// Prefer using S3TablesPutWarehouseMaintenanceConfigurationAction instead.
	S3TablesPutTableBucketMaintenanceConfigurationAction TableAction = "s3tables:PutTableBucketMaintenanceConfiguration"

	// S3TablesPutWarehousePolicyAction is an AIStor extension for setting warehouse policies.
	S3TablesPutWarehousePolicyAction TableAction = "s3tables:PutWarehousePolicy"

	// S3TablesPutWarehouseFormatVersionAction is an AIStor extension for setting
	// the Iceberg format versions a warehouse allows and the default for new tables.
	S3TablesPutWarehouseFormatVersionAction TableAction = "s3tables:PutWarehouseFormatVersion"

	// S3TablesGetWarehouseFormatVersionAction is an AIStor extension for
	// retrieving a warehouse's Iceberg format version configuration.
	S3TablesGetWarehouseFormatVersionAction TableAction = "s3tables:GetWarehouseFormatVersion"

	// S3TablesDeleteWarehouseFormatVersionAction is an AIStor extension for
	// removing a warehouse's Iceberg format version configuration.
	S3TablesDeleteWarehouseFormatVersionAction TableAction = "s3tables:DeleteWarehouseFormatVersion"

	// S3TablesPutTableBucketPolicyAction maps to the AWS `PutTableBucketPolicy` S3 Tables action.
	// Prefer using S3TablesPutWarehousePolicyAction instead.
	S3TablesPutTableBucketPolicyAction TableAction = "s3tables:PutTableBucketPolicy"

	// S3TablesGetConfigAction is an AIStor extension for retrieving catalog configuration.
	S3TablesGetConfigAction TableAction = "s3tables:GetConfig"

	// S3TablesTableMetricsAction is an AIStor extension exposing table metrics.
	S3TablesTableMetricsAction TableAction = "s3tables:TableMetrics"

	// S3TablesUpdateTableAction is an AIStor extension for Iceberg-compatible table updates.
	S3TablesUpdateTableAction TableAction = "s3tables:UpdateTable"

	// S3TablesCreateViewAction is an AIStor extension for creating Iceberg views.
	S3TablesCreateViewAction TableAction = "s3tables:CreateView"

	// S3TablesDeleteViewAction is an AIStor extension for deleting Iceberg views.
	S3TablesDeleteViewAction TableAction = "s3tables:DeleteView"

	// S3TablesGetViewAction is an AIStor extension for retrieving Iceberg views.
	S3TablesGetViewAction TableAction = "s3tables:GetView"

	// S3TablesRenameViewAction is an AIStor extension for renaming Iceberg views.
	S3TablesRenameViewAction TableAction = "s3tables:RenameView"

	// S3TablesUpdateViewAction is an AIStor extension for updating Iceberg views.
	S3TablesUpdateViewAction TableAction = "s3tables:UpdateView"

	// S3TablesListViewsAction is an AIStor extension for listing Iceberg views.
	S3TablesListViewsAction TableAction = "s3tables:ListViews"

	// S3TablesRegisterViewAction is an AIStor extension for registering Iceberg views.
	S3TablesRegisterViewAction TableAction = "s3tables:RegisterView"

	// S3TablesGetViewDataAction is an AIStor extension for reading the data a
	// DEFINER view exposes with its owner's rights. GetView alone grants only
	// the view's definition.
	S3TablesGetViewDataAction TableAction = "s3tables:GetViewData"

	// S3TablesSetViewSecurityAction is an AIStor extension for switching a
	// view between INVOKER and DEFINER security.
	S3TablesSetViewSecurityAction TableAction = "s3tables:SetViewSecurity"

	// S3TablesResolveViewChainAction is an AIStor extension that marks a
	// caller as a trusted query engine, whose referenced-by view chains the
	// catalog honors. Grant it only to engine identities. An Allow statement
	// grants it only by naming it exactly; s3tables:*, * and other wildcards
	// do not.
	S3TablesResolveViewChainAction TableAction = "s3tables:ResolveViewChain"

	// S3TablesCreateFunctionAction is an AIStor extension for creating Iceberg functions (SQL UDFs).
	S3TablesCreateFunctionAction TableAction = "s3tables:CreateFunction"

	// S3TablesDeleteFunctionAction is an AIStor extension for deleting Iceberg functions (SQL UDFs).
	S3TablesDeleteFunctionAction TableAction = "s3tables:DeleteFunction"

	// S3TablesGetFunctionAction is an AIStor extension for retrieving Iceberg functions (SQL UDFs).
	S3TablesGetFunctionAction TableAction = "s3tables:GetFunction"

	// S3TablesRenameFunctionAction is an AIStor extension for renaming Iceberg functions (SQL UDFs).
	S3TablesRenameFunctionAction TableAction = "s3tables:RenameFunction"

	// S3TablesUpdateFunctionAction is an AIStor extension for updating Iceberg functions (SQL UDFs).
	S3TablesUpdateFunctionAction TableAction = "s3tables:UpdateFunction"

	// S3TablesListFunctionsAction is an AIStor extension for listing Iceberg functions (SQL UDFs).
	S3TablesListFunctionsAction TableAction = "s3tables:ListFunctions"

	// S3TablesRegisterFunctionAction is an AIStor extension for registering Iceberg functions (SQL UDFs).
	S3TablesRegisterFunctionAction TableAction = "s3tables:RegisterFunction"

	// S3TablesUpdateNamespacePropertiesAction is an AIStor extension for updating namespace properties.
	S3TablesUpdateNamespacePropertiesAction TableAction = "s3tables:UpdateNamespaceProperties"

	// S3TablesUpgradeBucketToWarehouseAction is an AIStor extension gating conversion
	// of an existing regular bucket into a warehouse. It is a high-privilege action,
	// separate from CreateWarehouse, because converting a bucket brings its existing
	// objects under the warehouse (Tables) permission model.
	S3TablesUpgradeBucketToWarehouseAction TableAction = "s3tables:UpgradeBucketToWarehouse"

	// S3TablesTagWarehouseAction is an AIStor extension for tagging Iceberg warehouses.
	S3TablesTagWarehouseAction TableAction = "s3tables:TagWarehouse"
	// S3TablesUntagWarehouseAction is an AIStor extension for removing tags from Iceberg warehouses.
	S3TablesUntagWarehouseAction TableAction = "s3tables:UntagWarehouse"
	// S3TablesListTagsForWarehouseAction is an AIStor extension for listing tags on Iceberg warehouses.
	S3TablesListTagsForWarehouseAction TableAction = "s3tables:ListTagsForWarehouse"

	// S3TablesTagTableAction is an AIStor extension for tagging tables.
	S3TablesTagTableAction TableAction = "s3tables:TagTable"
	// S3TablesUntagTableAction is an AIStor extension for removing tags from tables.
	S3TablesUntagTableAction TableAction = "s3tables:UntagTable"
	// S3TablesListTagsForTableAction is an AIStor extension for listing tags on tables.
	S3TablesListTagsForTableAction TableAction = "s3tables:ListTagsForTable"

	// S3TablesPutTableAnnotationAction is an AIStor extension for attaching a
	// named annotation payload to a table.
	S3TablesPutTableAnnotationAction TableAction = "s3tables:PutTableAnnotation"
	// S3TablesGetTableAnnotationAction is an AIStor extension for reading one of a
	// table's annotations.
	S3TablesGetTableAnnotationAction TableAction = "s3tables:GetTableAnnotation"
	// S3TablesListTableAnnotationsAction is an AIStor extension for listing a
	// table's annotations.
	S3TablesListTableAnnotationsAction TableAction = "s3tables:ListTableAnnotations"
	// S3TablesDeleteTableAnnotationAction is an AIStor extension for removing one
	// of a table's annotations.
	S3TablesDeleteTableAnnotationAction TableAction = "s3tables:DeleteTableAnnotation"

	// S3TablesRepairTableAction is an AIStor extension for correcting the
	// file metrics a table's manifests record from an earlier diagnosis.
	S3TablesRepairTableAction TableAction = "s3tables:RepairTable"

	// AllS3TablesActions - all Amazon S3 Tables actions
	AllS3TablesActions TableAction = "s3tables:*"
)

// SupportedTableActions - list of all supported S3 Tables actions.
var SupportedTableActions = map[TableAction]struct{}{
	S3TablesCreateNamespaceAction:                        {},
	S3TablesCreateTableAction:                            {},
	S3TablesCreateTableBucketAction:                      {},
	S3TablesDeleteNamespaceAction:                        {},
	S3TablesDeleteTableAction:                            {},
	S3TablesDeleteTableBucketAction:                      {},
	S3TablesDeleteTableBucketEncryptionAction:            {},
	S3TablesDeleteTableBucketPolicyAction:                {},
	S3TablesDeleteTableEncryptionAction:                  {},
	S3TablesDeleteTablePolicyAction:                      {},
	S3TablesGetNamespaceAction:                           {},
	S3TablesGetTableAction:                               {},
	S3TablesGetTableBucketAction:                         {},
	S3TablesGetTableBucketEncryptionAction:               {},
	S3TablesGetTableBucketMaintenanceConfigurationAction: {},
	S3TablesGetTableBucketPolicyAction:                   {},
	S3TablesGetTableDataAction:                           {},
	S3TablesGetTableEncryptionAction:                     {},
	S3TablesGetTableMaintenanceConfigurationAction:       {},
	S3TablesGetTableMaintenanceJobStatusAction:           {},
	S3TablesGetTableMetadataLocationAction:               {},
	S3TablesGetTablePolicyAction:                         {},
	S3TablesListNamespacesAction:                         {},
	S3TablesListTableBucketsAction:                       {},
	S3TablesListTablesAction:                             {},
	S3TablesPutTableBucketEncryptionAction:               {},
	S3TablesPutTableBucketMaintenanceConfigurationAction: {},
	S3TablesPutTableBucketPolicyAction:                   {},
	S3TablesPutTableDataAction:                           {},
	S3TablesPutTableEncryptionAction:                     {},
	S3TablesPutTableMaintenanceConfigurationAction:       {},
	S3TablesPutTablePolicyAction:                         {},
	S3TablesRegisterTableAction:                          {},
	S3TablesRenameTableAction:                            {},
	S3TablesUpdateTableMetadataLocationAction:            {},
	S3TablesCreateWarehouseAction:                        {},
	S3TablesDeleteWarehouseAction:                        {},
	S3TablesDeleteWarehouseEncryptionAction:              {},
	S3TablesDeleteWarehousePolicyAction:                  {},
	S3TablesGetWarehouseAction:                           {},
	S3TablesGetWarehouseEncryptionAction:                 {},
	S3TablesGetWarehouseMaintenanceConfigurationAction:   {},
	S3TablesGetWarehousePolicyAction:                     {},
	S3TablesListWarehousesAction:                         {},
	S3TablesPutWarehouseEncryptionAction:                 {},
	S3TablesPutWarehouseMaintenanceConfigurationAction:   {},
	S3TablesPutWarehousePolicyAction:                     {},
	S3TablesPutWarehouseFormatVersionAction:              {},
	S3TablesGetWarehouseFormatVersionAction:              {},
	S3TablesDeleteWarehouseFormatVersionAction:           {},
	S3TablesGetConfigAction:                              {},
	S3TablesTableMetricsAction:                           {},
	S3TablesUpdateTableAction:                            {},
	S3TablesCreateViewAction:                             {},
	S3TablesDeleteViewAction:                             {},
	S3TablesGetViewAction:                                {},
	S3TablesRenameViewAction:                             {},
	S3TablesUpdateViewAction:                             {},
	S3TablesListViewsAction:                              {},
	S3TablesRegisterViewAction:                           {},
	S3TablesGetViewDataAction:                            {},
	S3TablesSetViewSecurityAction:                        {},
	S3TablesResolveViewChainAction:                       {},
	S3TablesCreateFunctionAction:                         {},
	S3TablesDeleteFunctionAction:                         {},
	S3TablesGetFunctionAction:                            {},
	S3TablesRenameFunctionAction:                         {},
	S3TablesUpdateFunctionAction:                         {},
	S3TablesListFunctionsAction:                          {},
	S3TablesRegisterFunctionAction:                       {},
	S3TablesUpdateNamespacePropertiesAction:              {},
	S3TablesUpgradeBucketToWarehouseAction:               {},
	S3TablesTagWarehouseAction:                           {},
	S3TablesUntagWarehouseAction:                         {},
	S3TablesListTagsForWarehouseAction:                   {},
	S3TablesTagTableAction:                               {},
	S3TablesUntagTableAction:                             {},
	S3TablesListTagsForTableAction:                       {},
	S3TablesPutTableAnnotationAction:                     {},
	S3TablesGetTableAnnotationAction:                     {},
	S3TablesListTableAnnotationsAction:                   {},
	S3TablesDeleteTableAnnotationAction:                  {},
	S3TablesRepairTableAction:                            {},
	AllS3TablesActions:                                   {},
}

// IsValid - checks if action is valid or not.
func (action TableAction) IsValid() bool {
	_, ok := SupportedTableActions[action]
	return ok
}

func createTableActionConditionKeyMap() map[Action]condition.KeySet {
	commonKeys := []condition.Key{}
	for _, keyName := range condition.CommonKeys {
		commonKeys = append(commonKeys, keyName.ToKey())
	}

	s3TablesNamespaceKey := condition.S3TablesNamespace.ToKey()
	s3TablesTableNameKey := condition.S3TablesTableName.ToKey()
	s3TablesViewNameKey := condition.S3TablesViewName.ToKey()
	s3TablesFunctionNameKey := condition.S3TablesFunctionName.ToKey()
	s3TablesKMSKeyKey := condition.S3TablesKMSKeyArn.ToKey()
	s3TablesSSEAlgorithmKey := condition.S3TablesSSEAlgorithm.ToKey()
	s3TablesRegisterLocationKey := condition.S3TablesRegisterLocation.ToKey()
	s3TablesWarehouseTagKey := condition.S3TablesWarehouseTag.ToKey()
	s3TablesTableTagKey := condition.S3TablesTableTag.ToKey()
	awsRequestTagKey := condition.AWSRequestTag.ToKey()
	awsTagKeysKey := condition.AWSTagKeys.ToKey()

	withCommon := func(keys ...condition.Key) condition.KeySet {
		merged := append([]condition.Key{}, commonKeys...)
		merged = append(merged, keys...)
		return condition.NewKeySet(merged...)
	}

	withWarehouseCommon := func(keys ...condition.Key) condition.KeySet {
		return withCommon(append([]condition.Key{s3TablesWarehouseTagKey}, keys...)...)
	}

	withTableCommon := func(keys ...condition.Key) condition.KeySet {
		return withWarehouseCommon(append([]condition.Key{
			s3TablesNamespaceKey,
			s3TablesTableNameKey,
			s3TablesTableTagKey,
		}, keys...)...)
	}

	withViewCommon := func(keys ...condition.Key) condition.KeySet {
		return withWarehouseCommon(append([]condition.Key{
			s3TablesNamespaceKey,
			s3TablesViewNameKey,
		}, keys...)...)
	}

	withFunctionCommon := func(keys ...condition.Key) condition.KeySet {
		return withWarehouseCommon(append([]condition.Key{
			s3TablesNamespaceKey,
			s3TablesFunctionNameKey,
		}, keys...)...)
	}

	tableActionConditionKeyMap := map[Action]condition.KeySet{}
	for act := range SupportedTableActions {
		tableActionConditionKeyMap[Action(act)] = condition.NewKeySet(commonKeys...)
	}

	// Override specific actions with their condition keys
	tableActionConditionKeyMap[Action(AllS3TablesActions)] = withCommon(
		s3TablesNamespaceKey,
		s3TablesTableNameKey,
		s3TablesViewNameKey,
		s3TablesFunctionNameKey,
		s3TablesKMSKeyKey,
		s3TablesSSEAlgorithmKey,
		s3TablesRegisterLocationKey,
		s3TablesWarehouseTagKey,
		s3TablesTableTagKey,
	)
	tableActionConditionKeyMap[Action(S3TablesCreateNamespaceAction)] = withWarehouseCommon(s3TablesNamespaceKey)
	tableActionConditionKeyMap[Action(S3TablesCreateTableAction)] = withWarehouseCommon(s3TablesNamespaceKey, s3TablesTableNameKey, s3TablesKMSKeyKey, s3TablesSSEAlgorithmKey, awsRequestTagKey, awsTagKeysKey)
	tableActionConditionKeyMap[Action(S3TablesCreateTableBucketAction)] = withCommon(s3TablesKMSKeyKey, s3TablesSSEAlgorithmKey)
	tableActionConditionKeyMap[Action(S3TablesDeleteNamespaceAction)] = withWarehouseCommon(s3TablesNamespaceKey)
	tableActionConditionKeyMap[Action(S3TablesDeleteTableAction)] = withTableCommon()
	tableActionConditionKeyMap[Action(S3TablesDeleteTableBucketAction)] = withWarehouseCommon()
	tableActionConditionKeyMap[Action(S3TablesDeleteTableBucketEncryptionAction)] = withWarehouseCommon()
	tableActionConditionKeyMap[Action(S3TablesDeleteTableBucketPolicyAction)] = withWarehouseCommon()
	tableActionConditionKeyMap[Action(S3TablesDeleteTableEncryptionAction)] = withTableCommon()
	tableActionConditionKeyMap[Action(S3TablesDeleteTablePolicyAction)] = withTableCommon()
	tableActionConditionKeyMap[Action(S3TablesGetNamespaceAction)] = withWarehouseCommon(s3TablesNamespaceKey)
	tableActionConditionKeyMap[Action(S3TablesGetTableAction)] = withTableCommon()
	tableActionConditionKeyMap[Action(S3TablesGetTableBucketAction)] = withWarehouseCommon()
	tableActionConditionKeyMap[Action(S3TablesGetTableBucketEncryptionAction)] = withWarehouseCommon()
	tableActionConditionKeyMap[Action(S3TablesGetTableBucketMaintenanceConfigurationAction)] = withWarehouseCommon()
	tableActionConditionKeyMap[Action(S3TablesGetTableBucketPolicyAction)] = withWarehouseCommon()
	tableActionConditionKeyMap[Action(S3TablesGetTableDataAction)] = withTableCommon()
	tableActionConditionKeyMap[Action(S3TablesGetTableEncryptionAction)] = withTableCommon()
	tableActionConditionKeyMap[Action(S3TablesGetTableMaintenanceConfigurationAction)] = withTableCommon()
	tableActionConditionKeyMap[Action(S3TablesGetTableMaintenanceJobStatusAction)] = withTableCommon()
	tableActionConditionKeyMap[Action(S3TablesGetTableMetadataLocationAction)] = withTableCommon()
	tableActionConditionKeyMap[Action(S3TablesGetTablePolicyAction)] = withTableCommon()
	tableActionConditionKeyMap[Action(S3TablesListNamespacesAction)] = withWarehouseCommon(s3TablesNamespaceKey)
	tableActionConditionKeyMap[Action(S3TablesListTableBucketsAction)] = withCommon()
	tableActionConditionKeyMap[Action(S3TablesListTablesAction)] = withWarehouseCommon(s3TablesNamespaceKey)
	tableActionConditionKeyMap[Action(S3TablesPutTableBucketEncryptionAction)] = withWarehouseCommon(s3TablesKMSKeyKey, s3TablesSSEAlgorithmKey)
	tableActionConditionKeyMap[Action(S3TablesPutTableBucketMaintenanceConfigurationAction)] = withWarehouseCommon()
	tableActionConditionKeyMap[Action(S3TablesPutTableBucketPolicyAction)] = withWarehouseCommon()
	tableActionConditionKeyMap[Action(S3TablesPutTableDataAction)] = withTableCommon()
	tableActionConditionKeyMap[Action(S3TablesPutTableEncryptionAction)] = withTableCommon(s3TablesKMSKeyKey, s3TablesSSEAlgorithmKey)
	tableActionConditionKeyMap[Action(S3TablesPutTableMaintenanceConfigurationAction)] = withTableCommon()
	tableActionConditionKeyMap[Action(S3TablesPutTablePolicyAction)] = withTableCommon()
	tableActionConditionKeyMap[Action(S3TablesRegisterTableAction)] = withTableCommon(s3TablesRegisterLocationKey)
	tableActionConditionKeyMap[Action(S3TablesRenameTableAction)] = withTableCommon()
	tableActionConditionKeyMap[Action(S3TablesUpdateTableMetadataLocationAction)] = withTableCommon()
	tableActionConditionKeyMap[Action(S3TablesCreateWarehouseAction)] = withCommon(s3TablesKMSKeyKey, s3TablesSSEAlgorithmKey)
	tableActionConditionKeyMap[Action(S3TablesUpgradeBucketToWarehouseAction)] = withCommon(s3TablesKMSKeyKey, s3TablesSSEAlgorithmKey)
	tableActionConditionKeyMap[Action(S3TablesDeleteWarehouseAction)] = withWarehouseCommon()
	tableActionConditionKeyMap[Action(S3TablesDeleteWarehouseEncryptionAction)] = withWarehouseCommon()
	tableActionConditionKeyMap[Action(S3TablesDeleteWarehousePolicyAction)] = withWarehouseCommon()
	tableActionConditionKeyMap[Action(S3TablesGetWarehouseAction)] = withWarehouseCommon()
	tableActionConditionKeyMap[Action(S3TablesGetWarehouseEncryptionAction)] = withWarehouseCommon()
	tableActionConditionKeyMap[Action(S3TablesGetWarehouseMaintenanceConfigurationAction)] = withWarehouseCommon()
	tableActionConditionKeyMap[Action(S3TablesGetWarehousePolicyAction)] = withWarehouseCommon()
	tableActionConditionKeyMap[Action(S3TablesListWarehousesAction)] = withCommon()
	tableActionConditionKeyMap[Action(S3TablesPutWarehouseEncryptionAction)] = withWarehouseCommon(s3TablesKMSKeyKey, s3TablesSSEAlgorithmKey)
	tableActionConditionKeyMap[Action(S3TablesPutWarehouseMaintenanceConfigurationAction)] = withWarehouseCommon()
	tableActionConditionKeyMap[Action(S3TablesPutWarehousePolicyAction)] = withWarehouseCommon()
	tableActionConditionKeyMap[Action(S3TablesPutWarehouseFormatVersionAction)] = withWarehouseCommon()
	tableActionConditionKeyMap[Action(S3TablesGetWarehouseFormatVersionAction)] = withWarehouseCommon()
	tableActionConditionKeyMap[Action(S3TablesDeleteWarehouseFormatVersionAction)] = withWarehouseCommon()
	tableActionConditionKeyMap[Action(S3TablesGetConfigAction)] = withWarehouseCommon()
	tableActionConditionKeyMap[Action(S3TablesTableMetricsAction)] = withTableCommon()
	tableActionConditionKeyMap[Action(S3TablesUpdateTableAction)] = withTableCommon()
	tableActionConditionKeyMap[Action(S3TablesCreateViewAction)] = withWarehouseCommon(s3TablesNamespaceKey, s3TablesViewNameKey)
	tableActionConditionKeyMap[Action(S3TablesDeleteViewAction)] = withViewCommon()
	tableActionConditionKeyMap[Action(S3TablesGetViewAction)] = withViewCommon()
	tableActionConditionKeyMap[Action(S3TablesRenameViewAction)] = withViewCommon()
	tableActionConditionKeyMap[Action(S3TablesUpdateViewAction)] = withViewCommon()
	tableActionConditionKeyMap[Action(S3TablesRegisterViewAction)] = withViewCommon(s3TablesRegisterLocationKey)
	tableActionConditionKeyMap[Action(S3TablesListViewsAction)] = withWarehouseCommon(s3TablesNamespaceKey)
	tableActionConditionKeyMap[Action(S3TablesGetViewDataAction)] = withViewCommon()
	tableActionConditionKeyMap[Action(S3TablesSetViewSecurityAction)] = withViewCommon()
	tableActionConditionKeyMap[Action(S3TablesResolveViewChainAction)] = withWarehouseCommon(s3TablesNamespaceKey)
	tableActionConditionKeyMap[Action(S3TablesCreateFunctionAction)] = withWarehouseCommon(s3TablesNamespaceKey, s3TablesFunctionNameKey)
	tableActionConditionKeyMap[Action(S3TablesDeleteFunctionAction)] = withFunctionCommon()
	tableActionConditionKeyMap[Action(S3TablesGetFunctionAction)] = withFunctionCommon()
	tableActionConditionKeyMap[Action(S3TablesRenameFunctionAction)] = withFunctionCommon()
	tableActionConditionKeyMap[Action(S3TablesUpdateFunctionAction)] = withFunctionCommon()
	tableActionConditionKeyMap[Action(S3TablesRegisterFunctionAction)] = withFunctionCommon(s3TablesRegisterLocationKey)
	tableActionConditionKeyMap[Action(S3TablesListFunctionsAction)] = withWarehouseCommon(s3TablesNamespaceKey)
	tableActionConditionKeyMap[Action(S3TablesUpdateNamespacePropertiesAction)] = withWarehouseCommon(s3TablesNamespaceKey)
	tableActionConditionKeyMap[Action(S3TablesTagWarehouseAction)] = withWarehouseCommon(awsRequestTagKey, awsTagKeysKey)
	tableActionConditionKeyMap[Action(S3TablesUntagWarehouseAction)] = withWarehouseCommon(awsTagKeysKey)
	tableActionConditionKeyMap[Action(S3TablesListTagsForWarehouseAction)] = withWarehouseCommon()
	tableActionConditionKeyMap[Action(S3TablesTagTableAction)] = withTableCommon(awsRequestTagKey, awsTagKeysKey)
	tableActionConditionKeyMap[Action(S3TablesUntagTableAction)] = withTableCommon(awsTagKeysKey)
	tableActionConditionKeyMap[Action(S3TablesListTagsForTableAction)] = withTableCommon()
	tableActionConditionKeyMap[Action(S3TablesPutTableAnnotationAction)] = withTableCommon()
	tableActionConditionKeyMap[Action(S3TablesGetTableAnnotationAction)] = withTableCommon()
	tableActionConditionKeyMap[Action(S3TablesListTableAnnotationsAction)] = withTableCommon()
	tableActionConditionKeyMap[Action(S3TablesDeleteTableAnnotationAction)] = withTableCommon()
	tableActionConditionKeyMap[Action(S3TablesRepairTableAction)] = withTableCommon()

	return tableActionConditionKeyMap
}

// tableActionConditionKeyMap - holds mapping of supported condition key for a table action.
var tableActionConditionKeyMap = createTableActionConditionKeyMap()

// tableActionScope is the kind of resource a table action is authorized
// against, and so which resource policies can grant it.
type tableActionScope uint8

const (
	// tableScopeGlobal is an action that names no existing warehouse. No
	// resource policy can grant it.
	tableScopeGlobal tableActionScope = iota + 1
	// tableScopeWarehouse is an action authorized on a warehouse, or on a
	// namespace, view, function or not-yet-created table in it. A warehouse
	// policy can grant it.
	tableScopeWarehouse
	// tableScopeTable is an action authorized on an existing table. A
	// warehouse or table policy can grant it.
	tableScopeTable
)

var tableActionScopes = map[TableAction]tableActionScope{
	S3TablesCreateWarehouseAction:          tableScopeGlobal,
	S3TablesUpgradeBucketToWarehouseAction: tableScopeGlobal,
	S3TablesCreateTableBucketAction:        tableScopeGlobal,
	S3TablesListWarehousesAction:           tableScopeGlobal,
	S3TablesListTableBucketsAction:         tableScopeGlobal,
	S3TablesTableMetricsAction:             tableScopeGlobal,
	S3TablesDeleteWarehouseAction:          tableScopeWarehouse,
	S3TablesDeleteTableBucketAction:        tableScopeWarehouse,
	S3TablesGetWarehouseAction:             tableScopeWarehouse,
	S3TablesGetTableBucketAction:           tableScopeWarehouse,
	S3TablesGetConfigAction:                tableScopeWarehouse,
	S3TablesListTagsForWarehouseAction:     tableScopeWarehouse,
	S3TablesTagWarehouseAction:             tableScopeWarehouse,
	S3TablesUntagWarehouseAction:           tableScopeWarehouse,

	S3TablesPutWarehouseEncryptionAction:      tableScopeWarehouse,
	S3TablesGetWarehouseEncryptionAction:      tableScopeWarehouse,
	S3TablesDeleteWarehouseEncryptionAction:   tableScopeWarehouse,
	S3TablesPutTableBucketEncryptionAction:    tableScopeWarehouse,
	S3TablesGetTableBucketEncryptionAction:    tableScopeWarehouse,
	S3TablesDeleteTableBucketEncryptionAction: tableScopeWarehouse,

	S3TablesPutWarehouseMaintenanceConfigurationAction:   tableScopeWarehouse,
	S3TablesGetWarehouseMaintenanceConfigurationAction:   tableScopeWarehouse,
	S3TablesPutTableBucketMaintenanceConfigurationAction: tableScopeWarehouse,
	S3TablesGetTableBucketMaintenanceConfigurationAction: tableScopeWarehouse,

	S3TablesPutWarehousePolicyAction:      tableScopeWarehouse,
	S3TablesGetWarehousePolicyAction:      tableScopeWarehouse,
	S3TablesDeleteWarehousePolicyAction:   tableScopeWarehouse,
	S3TablesPutTableBucketPolicyAction:    tableScopeWarehouse,
	S3TablesGetTableBucketPolicyAction:    tableScopeWarehouse,
	S3TablesDeleteTableBucketPolicyAction: tableScopeWarehouse,

	S3TablesPutWarehouseFormatVersionAction:    tableScopeWarehouse,
	S3TablesGetWarehouseFormatVersionAction:    tableScopeWarehouse,
	S3TablesDeleteWarehouseFormatVersionAction: tableScopeWarehouse,

	S3TablesCreateNamespaceAction:           tableScopeWarehouse,
	S3TablesDeleteNamespaceAction:           tableScopeWarehouse,
	S3TablesGetNamespaceAction:              tableScopeWarehouse,
	S3TablesListNamespacesAction:            tableScopeWarehouse,
	S3TablesUpdateNamespacePropertiesAction: tableScopeWarehouse,
	S3TablesListTablesAction:                tableScopeWarehouse,
	S3TablesCreateTableAction:               tableScopeWarehouse,
	S3TablesRegisterTableAction:             tableScopeWarehouse,

	S3TablesCreateViewAction:   tableScopeWarehouse,
	S3TablesDeleteViewAction:   tableScopeWarehouse,
	S3TablesGetViewAction:      tableScopeWarehouse,
	S3TablesRenameViewAction:   tableScopeWarehouse,
	S3TablesUpdateViewAction:   tableScopeWarehouse,
	S3TablesListViewsAction:    tableScopeWarehouse,
	S3TablesRegisterViewAction: tableScopeWarehouse,

	S3TablesGetViewDataAction:      tableScopeWarehouse,
	S3TablesSetViewSecurityAction:  tableScopeWarehouse,
	S3TablesResolveViewChainAction: tableScopeWarehouse,

	S3TablesCreateFunctionAction:   tableScopeWarehouse,
	S3TablesDeleteFunctionAction:   tableScopeWarehouse,
	S3TablesGetFunctionAction:      tableScopeWarehouse,
	S3TablesRenameFunctionAction:   tableScopeWarehouse,
	S3TablesUpdateFunctionAction:   tableScopeWarehouse,
	S3TablesListFunctionsAction:    tableScopeWarehouse,
	S3TablesRegisterFunctionAction: tableScopeWarehouse,

	S3TablesDeleteTableAction:                      tableScopeTable,
	S3TablesGetTableAction:                         tableScopeTable,
	S3TablesRenameTableAction:                      tableScopeTable,
	S3TablesUpdateTableAction:                      tableScopeTable,
	S3TablesGetTableDataAction:                     tableScopeTable,
	S3TablesPutTableDataAction:                     tableScopeTable,
	S3TablesGetTableMetadataLocationAction:         tableScopeTable,
	S3TablesUpdateTableMetadataLocationAction:      tableScopeTable,
	S3TablesPutTableEncryptionAction:               tableScopeTable,
	S3TablesGetTableEncryptionAction:               tableScopeTable,
	S3TablesDeleteTableEncryptionAction:            tableScopeTable,
	S3TablesPutTableMaintenanceConfigurationAction: tableScopeTable,
	S3TablesGetTableMaintenanceConfigurationAction: tableScopeTable,
	S3TablesGetTableMaintenanceJobStatusAction:     tableScopeTable,
	S3TablesPutTablePolicyAction:                   tableScopeTable,
	S3TablesGetTablePolicyAction:                   tableScopeTable,
	S3TablesDeleteTablePolicyAction:                tableScopeTable,
	S3TablesTagTableAction:                         tableScopeTable,
	S3TablesUntagTableAction:                       tableScopeTable,
	S3TablesListTagsForTableAction:                 tableScopeTable,
	S3TablesPutTableAnnotationAction:               tableScopeTable,
	S3TablesGetTableAnnotationAction:               tableScopeTable,
	S3TablesListTableAnnotationsAction:             tableScopeTable,
	S3TablesDeleteTableAnnotationAction:            tableScopeTable,
	S3TablesRepairTableAction:                      tableScopeTable,
}

// scope returns the kind of resource action is authorized against, or zero
// for an action that is not a single supported table action.
func (action TableAction) scope() tableActionScope {
	return tableActionScopes[action]
}

// IsGlobal reports whether action names no existing warehouse, such as
// CreateWarehouse or ListWarehouses. No warehouse or table policy can allow or
// deny it.
func (action TableAction) IsGlobal() bool {
	return action.scope() == tableScopeGlobal
}
