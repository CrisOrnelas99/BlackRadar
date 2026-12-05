// Package repository provides asset persistence operations.
package repository

import (
	"fmt"

	"blackradar/api/common/pagination"
	"blackradar/api/model"
	appcontext "blackradar/api/platform/requestcontext"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// AssetRepository persists asset records.
type AssetRepository struct {
	db *gorm.DB
}

var _ AssetRepositoryInterface = (*AssetRepository)(nil)

// NewAssetRepository creates an asset repository backed by the supplied database.
func NewAssetRepository(db *gorm.DB) *AssetRepository {
	return &AssetRepository{db: db}
}

// FindByUser returns one filtered and ordered page of assets and its scoped count.
func (r *AssetRepository) FindByUser(ec *appcontext.GinContext, userID string, query model.AssetListQuery) (pagination.Page[model.Asset], error) {
	request := query.Pagination
	result := pagination.Page[model.Asset]{Page: request.Page, PageSize: request.PageSize, Items: []model.Asset{}}
	database := assetListDatabase(r.dbForContext(ec).WithContext(ec.RequestContext()), userID)
	database = applyAssetListFilters(database, query)
	if err := database.Model(&model.Asset{}).Count(&result.TotalCount).Error; err != nil {
		return pagination.Page[model.Asset]{}, fmt.Errorf("%w: count assets: %w", ErrPersistenceFailure, err)
	}
	if result.TotalCount == 0 {
		return result, nil
	}
	if err := database.Preload("Assessment").Order(assetListOrder(query)).Order("assets.id ASC").Offset((request.Page - 1) * request.PageSize).Limit(request.PageSize).Find(&result.Items).Error; err != nil {
		return pagination.Page[model.Asset]{}, fmt.Errorf("%w: read asset page: %w", ErrPersistenceFailure, err)
	}
	if err := r.loadVulnerabilityCounts(ec, result.Items, userID); err != nil {
		return pagination.Page[model.Asset]{}, err
	}
	return result, nil
}

// SummarizeByUser returns dashboard aggregate counts for a user's active assets.
func (r *AssetRepository) SummarizeByUser(ec *appcontext.GinContext, userID string) (model.AssetSummary, error) {
	var summary model.AssetSummary
	err := assetSummaryDatabase(r.dbForContext(ec).WithContext(ec.RequestContext()), userID).Scan(&summary).Error
	if err != nil {
		return model.AssetSummary{}, fmt.Errorf("%w: summarize assets: %w", ErrPersistenceFailure, err)
	}

	return summary, nil
}

// FindTopRiskAssetsForUser returns active assets ordered by backend risk priority.
func (r *AssetRepository) FindTopRiskAssetsForUser(ec *appcontext.GinContext, userID string, limit int) ([]model.Asset, error) {
	if limit < 1 {
		return []model.Asset{}, nil
	}

	var assets []model.Asset
	err := assetListDatabase(r.dbForContext(ec).WithContext(ec.RequestContext()), userID).
		Preload("Assessment").
		Order(topRiskAssetOrder()).
		Order("assets.id ASC").
		Limit(limit).
		Find(&assets).Error
	if err != nil {
		return nil, fmt.Errorf("%w: read top risk assets: %w", ErrPersistenceFailure, err)
	}
	if err := r.loadVulnerabilityCounts(ec, assets, userID); err != nil {
		return nil, err
	}
	return assets, nil
}

// loadVulnerabilityCounts adds active vulnerability counts to owned assets.
func (r *AssetRepository) loadVulnerabilityCounts(ec *appcontext.GinContext, assets []model.Asset, userID string) error {
	if len(assets) == 0 {
		return nil
	}

	type vulnerabilityCount struct {
		AssetID string
		Count   int64
	}

	assetIDs := make([]string, 0, len(assets))
	for _, asset := range assets {
		assetIDs = append(assetIDs, asset.ID)
	}

	var counts []vulnerabilityCount
	err := r.dbForContext(ec).WithContext(ec.RequestContext()).
		Table("asset_vulnerabilities av").
		Select("av.asset_id, COUNT(*) AS count").
		Joins("JOIN vulnerabilities v ON v.id = av.vulnerability_id AND v.organization_id = (SELECT organization_id FROM users WHERE id = ?) AND v.deleted_at IS NULL", userID).
		Where("av.asset_id IN ? AND av.deleted_at IS NULL", assetIDs).
		Group("av.asset_id").
		Scan(&counts).Error
	if err != nil {
		return fmt.Errorf("%w: count asset vulnerabilities: %w", ErrPersistenceFailure, err)
	}

	countByAssetID := make(map[string]int, len(counts))
	for _, count := range counts {
		countByAssetID[count.AssetID] = int(count.Count)
	}
	for index := range assets {
		assets[index].VulnerabilityCount = countByAssetID[assets[index].ID]
	}

	return nil
}

// FindAsset returns an asset in the authenticated caller's organization.
func (r *AssetRepository) FindAsset(ec *appcontext.GinContext, key model.Asset) (model.Asset, error) {
	userID, err := ec.UserID()
	if err != nil {
		return model.Asset{}, fmt.Errorf("%w: asset scope: %w", ErrPersistenceFailure, err)
	}
	var asset model.Asset
	err = r.dbForContext(ec).WithContext(ec.RequestContext()).
		Preload("Assessment").
		Where("organization_id = (SELECT organization_id FROM users WHERE id = ?) AND id = ?", userID, key.ID).
		First(&asset).Error
	if err != nil {
		return model.Asset{}, translateAssetDatabaseError(err)
	}
	if err := r.loadActiveVulnerabilitiesForAsset(ec, &asset, userID); err != nil {
		return model.Asset{}, err
	}
	asset.VulnerabilityCount = len(asset.Vulnerabilities)
	return asset, nil
}

// ExistsBySignature checks a normalized signature in the caller's organization.
func (r *AssetRepository) ExistsBySignature(ec *appcontext.GinContext, asset model.Asset) (bool, error) {
	userID, err := ec.UserID()
	if err != nil {
		return false, fmt.Errorf("%w: asset scope: %w", ErrPersistenceFailure, err)
	}
	var count int64
	err = r.dbForContext(ec).WithContext(ec.RequestContext()).
		Model(&model.Asset{}).
		Where(`organization_id = (SELECT organization_id FROM users WHERE id = ?)
			AND LOWER(name) = ?
			AND LOWER(type) = ?
			AND LOWER(owner) = ?
			AND LOWER(criticality) = ?
			AND LOWER(COALESCE(operating_system, '')) = ?
			AND LOWER(COALESCE(vendor, '')) = ?
			AND LOWER(COALESCE(product, '')) = ?
			AND LOWER(COALESCE(version, '')) = ?
			AND LOWER(COALESCE(device_model, '')) = ?`,
			userID, asset.Name, asset.Type, asset.Owner, asset.Criticality,
			optionalAssetString(asset.OperatingSystem), optionalAssetString(asset.Vendor),
			optionalAssetString(asset.Product), optionalAssetString(asset.Version),
			optionalAssetString(asset.DeviceModel)).
		Count(&count).Error
	return count > 0, translateAssetDatabaseError(err)
}

// CreateAssessment inserts the assessment prepared by the service.
func (r *AssetRepository) CreateAssessment(ec *appcontext.GinContext, assessment model.AssetAssessment) (model.AssetAssessment, error) {
	err := r.dbForContext(ec).WithContext(ec.RequestContext()).Omit(clause.Associations).Create(&assessment).Error
	if err != nil {
		return model.AssetAssessment{}, translateAssetDatabaseError(err)
	}
	return assessment, nil
}

// CreateAsset inserts only the asset row, using the existing context transaction.
func (r *AssetRepository) CreateAsset(ec *appcontext.GinContext, asset model.Asset) (model.Asset, error) {
	err := r.dbForContext(ec).WithContext(ec.RequestContext()).Omit(clause.Associations).Create(&asset).Error
	if err != nil {
		return model.Asset{}, translateAssetDatabaseError(err)
	}
	return asset, nil
}

// UpdateAsset updates inventory columns without upserting or saving associations.
func (r *AssetRepository) UpdateAsset(ec *appcontext.GinContext, asset model.Asset) error {
	userID, err := ec.UserID()
	if err != nil {
		return fmt.Errorf("%w: asset scope: %w", ErrPersistenceFailure, err)
	}
	asset.UpdatedByID = &userID
	result := r.dbForContext(ec).WithContext(ec.RequestContext()).
		Model(&model.Asset{}).
		Where("id = ? AND organization_id = (SELECT organization_id FROM users WHERE id = ?)", asset.ID, userID).
		Select("Name", "Type", "Description", "OperatingSystem", "Vendor", "Product", "Version", "DeviceModel", "Owner", "Criticality", "UpdatedByID", "UpdatedAt").
		Omit(clause.Associations).
		Updates(&asset)
	if result.Error != nil {
		return translateAssetDatabaseError(result.Error)
	}
	if result.RowsAffected == 0 {
		return ErrRecordNotFound
	}
	return nil
}

// DeleteAsset soft-deletes only the scoped asset row.
func (r *AssetRepository) DeleteAsset(ec *appcontext.GinContext, asset model.Asset) error {
	userID, err := ec.UserID()
	if err != nil {
		return fmt.Errorf("%w: asset scope: %w", ErrPersistenceFailure, err)
	}
	result := r.dbForContext(ec).WithContext(ec.RequestContext()).
		Where("id = ? AND organization_id = (SELECT organization_id FROM users WHERE id = ?)", asset.ID, userID).
		Delete(&model.Asset{})
	if result.Error != nil {
		return translateAssetDatabaseError(result.Error)
	}
	if result.RowsAffected == 0 {
		return ErrRecordNotFound
	}
	return nil
}

// DeleteRelationships soft-deletes assignments before their asset is deleted.
func (r *AssetRepository) DeleteRelationships(ec *appcontext.GinContext, asset model.Asset) error {
	userID, err := ec.UserID()
	if err != nil {
		return fmt.Errorf("%w: asset scope: %w", ErrPersistenceFailure, err)
	}
	err = r.dbForContext(ec).WithContext(ec.RequestContext()).
		Where(`asset_id IN (SELECT id FROM assets WHERE id = ?
			AND organization_id = (SELECT organization_id FROM users WHERE id = ?)
			AND deleted_at IS NULL)`, asset.ID, userID).
		Delete(&model.AssetVulnerability{}).Error
	return translateAssetDatabaseError(err)
}

// DeleteAssessment deletes the stored assessment reference, not a supplied ID.
func (r *AssetRepository) DeleteAssessment(ec *appcontext.GinContext, asset model.Asset) error {
	userID, err := ec.UserID()
	if err != nil {
		return fmt.Errorf("%w: asset scope: %w", ErrPersistenceFailure, err)
	}
	err = r.dbForContext(ec).WithContext(ec.RequestContext()).
		Where(`id IN (SELECT asset_assessment_id FROM assets WHERE id = ?
			AND organization_id = (SELECT organization_id FROM users WHERE id = ?))`, asset.ID, userID).
		Delete(&model.AssetAssessment{}).Error
	return translateAssetDatabaseError(err)
}

// DeleteUnreferencedVulnerabilities performs conditional cleanup requested by the service.
func (r *AssetRepository) DeleteUnreferencedVulnerabilities(ec *appcontext.GinContext, asset model.Asset) error {
	userID, err := ec.UserID()
	if err != nil {
		return fmt.Errorf("%w: asset scope: %w", ErrPersistenceFailure, err)
	}
	ids := make([]string, 0, len(asset.Vulnerabilities))
	for _, vulnerability := range asset.Vulnerabilities {
		ids = append(ids, vulnerability.ID)
	}
	err = r.dbForContext(ec).WithContext(ec.RequestContext()).
		Where("id IN ? AND organization_id = (SELECT organization_id FROM users WHERE id = ?)", ids, userID).
		Where(`NOT EXISTS (SELECT 1 FROM asset_vulnerabilities av
			WHERE av.vulnerability_id = vulnerabilities.id AND av.deleted_at IS NULL)`).
		Delete(&model.Vulnerability{}).Error
	return translateAssetDatabaseError(err)
}
