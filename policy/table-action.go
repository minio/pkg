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

// TableAction - S3 Tables policy action.
type TableAction string

// IsValid - checks if action is valid or not.
func (action TableAction) IsValid() bool {
	_, ok := SupportedTableActions[action]
	return ok
}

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
