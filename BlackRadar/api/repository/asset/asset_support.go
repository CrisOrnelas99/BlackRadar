// Package repository support contains shared helpers for asset persistence.
package repository

import (
	"blackradar/api/model"
	platformdb "blackradar/api/platform/db"
	appcontext "blackradar/api/platform/requestcontext"
	"errors"
	"fmt"
	"strings"

	"gorm.io/gorm"
)

const vulnerabilityCountColumn = "COALESCE(asset_vulnerability_counts.vulnerability_count, 0)"

func assetSummaryDatabase(database *gorm.DB, userID string) *gorm.DB {
	return database.Table("assets").
		Select(`
			COUNT(*) AS total_count,
			COALESCE(SUM(CASE WHEN COALESCE(asset_assessments.selected_cpe, '') = '' THEN 1 ELSE 0 END), 0) AS unscanned_count,
			COALESCE(SUM(CASE WHEN EXISTS (
				SELECT 1
				FROM asset_vulnerabilities av
				JOIN vulnerabilities v ON v.id = av.vulnerability_id AND v.organization_id = assets.organization_id AND v.deleted_at IS NULL
				WHERE av.asset_id = assets.id AND av.deleted_at IS NULL
			) THEN 1 ELSE 0 END), 0) AS with_vulnerabilities_count,
			COALESCE(SUM(CASE WHEN LOWER(COALESCE(assets.risk_level, 'Low')) = 'low' THEN 1 ELSE 0 END), 0) AS low_risk_count,
			COALESCE(SUM(CASE WHEN LOWER(COALESCE(assets.risk_level, 'Low')) = 'medium' THEN 1 ELSE 0 END), 0) AS medium_risk_count,
			COALESCE(SUM(CASE WHEN LOWER(COALESCE(assets.risk_level, 'Low')) = 'high' THEN 1 ELSE 0 END), 0) AS high_risk_count,
			COALESCE(SUM(CASE WHEN LOWER(COALESCE(assets.risk_level, 'Low')) = 'critical' THEN 1 ELSE 0 END), 0) AS critical_risk_count`).
		Joins("LEFT JOIN asset_assessments ON asset_assessments.id = assets.asset_assessment_id AND asset_assessments.deleted_at IS NULL").
		Where("assets.organization_id = (SELECT organization_id FROM users WHERE id = ?) AND assets.deleted_at IS NULL", userID)
}

func assetListDatabase(database *gorm.DB, userID string) *gorm.DB {
	vulnerabilityCounts := database.Session(&gorm.Session{NewDB: true}).
		Table("asset_vulnerabilities av").
		Select("av.asset_id, COUNT(*) AS vulnerability_count").
		Joins("JOIN vulnerabilities v ON v.id = av.vulnerability_id AND v.organization_id = (SELECT organization_id FROM users WHERE id = ?) AND v.deleted_at IS NULL", userID).
		Where("av.deleted_at IS NULL").
		Group("av.asset_id")

	return database.Model(&model.Asset{}).
		Joins("LEFT JOIN (?) asset_vulnerability_counts ON asset_vulnerability_counts.asset_id = assets.id", vulnerabilityCounts).
		Where("assets.organization_id = (SELECT organization_id FROM users WHERE id = ?)", userID)
}

func applyAssetListFilters(database *gorm.DB, query model.AssetListQuery) *gorm.DB {
	if query.Search != "" {
		database = database.Where(`LOWER(assets.name) LIKE ? ESCAPE '\'`, assetSearchPattern(query.Search))
	}
	filters := []struct {
		column string
		value  string
	}{
		{column: "assets.criticality", value: query.Criticality},
		{column: "COALESCE(assets.risk_level, 'Low')", value: query.RiskLevel},
		{column: "assets.type", value: query.Type},
		{column: "assets.owner", value: query.Owner},
		{column: "COALESCE(assets.operating_system, '')", value: query.OperatingSystem},
		{column: "COALESCE(assets.vendor, '')", value: query.Vendor},
		{column: "COALESCE(assets.product, '')", value: query.Product},
		{column: "COALESCE(assets.version, '')", value: query.Version},
	}
	for _, filter := range filters {
		if filter.value != "" {
			database = database.Where("LOWER("+filter.column+") = LOWER(?)", filter.value)
		}
	}

	if query.VulnerabilityValue == nil || query.VulnerabilityMode == model.AssetVulnerabilityFilterAny {
		return database
	}
	operator := "="
	switch query.VulnerabilityMode {
	case model.AssetVulnerabilityFilterAtLeast:
		operator = ">="
	case model.AssetVulnerabilityFilterAtMost:
		operator = "<="
	}
	return database.Where(vulnerabilityCountColumn+" "+operator+" ?", *query.VulnerabilityValue)
}

func assetSearchPattern(value string) string {
	escaped := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(strings.ToLower(value))
	return "%" + escaped + "%"
}

func assetListOrder(query model.AssetListQuery) string {
	column := "LOWER(assets.name)"
	switch query.SortField {
	case model.AssetSortCriticality:
		column = "LOWER(assets.criticality)"
	case model.AssetSortRiskLevel:
		column = "LOWER(COALESCE(assets.risk_level, 'Low'))"
	case model.AssetSortVulnerabilityCount:
		column = vulnerabilityCountColumn
	case model.AssetSortType:
		column = "LOWER(assets.type)"
	case model.AssetSortOwner:
		column = "LOWER(assets.owner)"
	case model.AssetSortOperatingSystem:
		column = "LOWER(COALESCE(assets.operating_system, ''))"
	case model.AssetSortVendor:
		column = "LOWER(COALESCE(assets.vendor, ''))"
	case model.AssetSortProduct:
		column = "LOWER(COALESCE(assets.product, ''))"
	case model.AssetSortVersion:
		column = "LOWER(COALESCE(assets.version, ''))"
	}
	direction := "ASC"
	if query.SortDirection == model.AssetSortDescending {
		direction = "DESC"
	}
	return column + " " + direction
}

func topRiskAssetOrder() string {
	return `CASE LOWER(COALESCE(assets.risk_level, 'low'))
		WHEN 'critical' THEN 4
		WHEN 'high' THEN 3
		WHEN 'medium' THEN 2
		ELSE 1
	END DESC`
}

// dbForContext returns the request-scoped database when present, otherwise the repository database.
func (r *AssetRepository) dbForContext(ec *appcontext.GinContext) *gorm.DB {
	if ec != nil && ec.Database() != nil {
		return ec.Database()
	}
	return r.db
}

// loadActiveVulnerabilitiesForAsset loads active vulnerability assignments for an asset.
func (r *AssetRepository) loadActiveVulnerabilitiesForAsset(ec *appcontext.GinContext, asset *model.Asset, userID string) error {
	vulnerabilities, err := r.findVulnerabilitiesForAsset(ec, asset.ID, userID)
	if err != nil {
		return err
	}
	asset.Vulnerabilities = vulnerabilities
	return nil
}

// findVulnerabilitiesForAsset returns active vulnerabilities attached to an owned asset.
func (r *AssetRepository) findVulnerabilitiesForAsset(ec *appcontext.GinContext, assetID string, userID string) ([]model.Vulnerability, error) {
	var vulnerabilities []model.Vulnerability
	err := r.dbForContext(ec).WithContext(ec.RequestContext()).
		Model(&model.Vulnerability{}).
		Joins("JOIN asset_vulnerabilities av ON av.vulnerability_id = vulnerabilities.id AND av.deleted_at IS NULL").
		Joins("JOIN assets a ON a.id = av.asset_id AND a.deleted_at IS NULL").
		Where("av.asset_id = ? AND a.organization_id = (SELECT organization_id FROM users WHERE id = ?) AND vulnerabilities.organization_id = a.organization_id", assetID, userID).
		Order("vulnerabilities.id").
		Find(&vulnerabilities).Error
	if err != nil {
		return nil, fmt.Errorf("%w: load asset vulnerabilities: %w", ErrPersistenceFailure, err)
	}
	if err := r.loadAffectedAssetCounts(ec, vulnerabilities, userID); err != nil {
		return nil, err
	}
	return vulnerabilities, nil
}

// FindTopVulnerabilitiesForAsset returns the highest-severity active vulnerabilities attached to an owned asset.
func (r *AssetRepository) FindTopVulnerabilitiesForAsset(ec *appcontext.GinContext, assetID string, userID string, limit int) ([]model.Vulnerability, error) {
	if limit < 1 {
		return []model.Vulnerability{}, nil
	}

	var vulnerabilities []model.Vulnerability
	err := r.dbForContext(ec).WithContext(ec.RequestContext()).
		Model(&model.Vulnerability{}).
		Joins("JOIN asset_vulnerabilities av ON av.vulnerability_id = vulnerabilities.id AND av.deleted_at IS NULL").
		Joins("JOIN assets a ON a.id = av.asset_id AND a.deleted_at IS NULL").
		Where("av.asset_id = ? AND a.organization_id = (SELECT organization_id FROM users WHERE id = ?) AND vulnerabilities.organization_id = a.organization_id", assetID, userID).
		Order(vulnerabilitySeverityOrder()).
		Order("vulnerabilities.id ASC").
		Limit(limit).
		Find(&vulnerabilities).Error
	if err != nil {
		return nil, fmt.Errorf("%w: load top asset vulnerabilities: %w", ErrPersistenceFailure, err)
	}
	return vulnerabilities, nil
}

func vulnerabilitySeverityOrder() string {
	return `CASE LOWER(vulnerabilities.severity)
		WHEN 'critical' THEN 4
		WHEN 'high' THEN 3
		WHEN 'medium' THEN 2
		WHEN 'low' THEN 1
		ELSE 0
	END DESC`
}

// loadAffectedAssetCounts adds active owned-asset counts to vulnerabilities.
func (r *AssetRepository) loadAffectedAssetCounts(ec *appcontext.GinContext, vulnerabilities []model.Vulnerability, userID string) error {
	if len(vulnerabilities) == 0 {
		return nil
	}

	type affectedAssetCount struct {
		VulnerabilityID string
		Count           int64
	}

	vulnerabilityIDs := make([]string, 0, len(vulnerabilities))
	for _, vulnerability := range vulnerabilities {
		vulnerabilityIDs = append(vulnerabilityIDs, vulnerability.ID)
	}

	var counts []affectedAssetCount
	err := r.dbForContext(ec).WithContext(ec.RequestContext()).
		Table("asset_vulnerabilities av").
		Select("av.vulnerability_id, COUNT(*) AS count").
		Joins("JOIN assets a ON a.id = av.asset_id AND a.organization_id = (SELECT organization_id FROM users WHERE id = ?) AND a.deleted_at IS NULL", userID).
		Where("av.vulnerability_id IN ? AND av.deleted_at IS NULL", vulnerabilityIDs).
		Group("av.vulnerability_id").
		Scan(&counts).Error
	if err != nil {
		return fmt.Errorf("%w: count vulnerability assets: %w", ErrPersistenceFailure, err)
	}

	countByVulnerabilityID := make(map[string]int, len(counts))
	for _, count := range counts {
		countByVulnerabilityID[count.VulnerabilityID] = int(count.Count)
	}
	for index := range vulnerabilities {
		vulnerabilities[index].AffectedAssetCount = countByVulnerabilityID[vulnerabilities[index].ID]
	}

	return nil
}

// translateAssetDatabaseError preserves both the repository category and driver cause.
func translateAssetDatabaseError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return ErrRecordNotFound
	}
	databaseErr := platformdb.TranslateDatabaseError(err)
	switch {
	case errors.Is(databaseErr, platformdb.ErrUniqueViolation) && platformdb.IsPrimaryKeyViolation(err):
		return fmt.Errorf("%w: %w", ErrPrimaryKeyViolation, databaseErr)
	case errors.Is(databaseErr, platformdb.ErrForeignKeyViolation):
		return fmt.Errorf("%w: %w", ErrForeignKeyViolation, databaseErr)
	case errors.Is(databaseErr, platformdb.ErrNotNullViolation):
		return fmt.Errorf("%w: %w", ErrNotNullViolation, databaseErr)
	case errors.Is(databaseErr, platformdb.ErrCheckConstraintViolation):
		return fmt.Errorf("%w: %w", ErrCheckConstraintViolation, databaseErr)
	default:
		return fmt.Errorf("%w: %w", ErrPersistenceFailure, databaseErr)
	}
}

// optionalAssetString returns the pointed string value or an empty string.
func optionalAssetString(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}
