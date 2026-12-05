// Package service provides asset-related application services.
package service

import (
	"blackradar/api/common/pagination"
	"blackradar/api/model"
	platformdb "blackradar/api/platform/db"
	appcontext "blackradar/api/platform/requestcontext"
	transactionboundary "blackradar/api/platform/transaction"
	assetrepository "blackradar/api/repository/asset"
	assetriskservice "blackradar/api/service/asset_risk"
	auditservice "blackradar/api/service/audit"
)

// assetServiceImpl implements asset business workflows.
type assetServiceImpl struct {
	assetRepository   assetrepository.AssetRepositoryInterface
	auditService      auditservice.Service
	transactionRunner transactionboundary.Runner
}

var _ AssetService = (*assetServiceImpl)(nil)

// NewAssetService creates an asset service backed by the supplied repository.
func NewAssetService(assetRepository assetrepository.AssetRepositoryInterface, auditServices ...auditservice.Service) *assetServiceImpl {
	service := &assetServiceImpl{
		assetRepository:   assetRepository,
		transactionRunner: platformdb.RequestTransactionRunner{},
	}
	if len(auditServices) > 0 {
		service.auditService = auditServices[0]
	}
	return service
}

// GetAssetPage returns one bounded page of assets in the authenticated user's organization.
func (s *assetServiceImpl) GetAssetPage(ec *appcontext.GinContext, query model.AssetListQuery) (pagination.Page[model.Asset], error) {
	userID, err := authenticatedUserID(ec)
	if err != nil {
		return pagination.Page[model.Asset]{}, err
	}
	query, err = normalizeAssetListQuery(query)
	if err != nil {
		return pagination.Page[model.Asset]{}, err
	}
	assets, err := s.assetRepository.FindByUser(ec, userID, query)
	if err != nil {
		return pagination.Page[model.Asset]{}, translateAssetRepositoryError(err)
	}
	totalPages := assets.TotalPages()
	if totalPages > 0 && assets.Page > totalPages {
		query.Pagination.Page = totalPages
		assets, err = s.assetRepository.FindByUser(ec, userID, query)
	}
	return assets, translateAssetRepositoryError(err)
}

// GetAssetSummary returns dashboard aggregate counts for the authenticated user's assets.
func (s *assetServiceImpl) GetAssetSummary(ec *appcontext.GinContext) (model.AssetSummary, error) {
	userID, err := authenticatedUserID(ec)
	if err != nil {
		return model.AssetSummary{}, err
	}

	summary, err := s.assetRepository.SummarizeByUser(ec, userID)
	return summary, translateAssetRepositoryError(err)
}

// GetAsset returns a single asset in the authenticated user's organization.
func (s *assetServiceImpl) GetAsset(ec *appcontext.GinContext, id string) (model.Asset, error) {
	if _, err := authenticatedUserID(ec); err != nil {
		return model.Asset{}, err
	}
	asset, err := s.assetRepository.FindAsset(ec, model.Asset{Model: model.Model{ID: id}})
	return asset, translateAssetRepositoryError(err)
}

// GetAssetVulnerabilities returns active vulnerabilities attached to a scoped asset.
func (s *assetServiceImpl) GetAssetVulnerabilities(ec *appcontext.GinContext, id string) ([]model.Vulnerability, error) {
	asset, err := s.GetAsset(ec, id)
	if err != nil {
		return nil, err
	}
	return asset.Vulnerabilities, nil
}

// CreateAsset validates and creates a new asset for the authenticated user.
func (s *assetServiceImpl) CreateAsset(ec *appcontext.GinContext, asset model.Asset) (model.Asset, error) {
	asset = normalizeAssetDisplayFields(asset)
	asset.RiskLevel = assetriskservice.CalculateRiskLevel(asset.Criticality, nil)
	if err := validateAsset(asset); err != nil {
		return model.Asset{}, ErrInvalidAssetData
	}
	userID, err := authenticatedUserID(ec)
	if err != nil {
		return model.Asset{}, err
	}
	asset.UserID = userID
	asset.OrganizationID = model.SingleOrganizationID

	exists, err := s.assetRepository.ExistsBySignature(ec, normalizedAssetSignature(asset))
	if err != nil {
		return model.Asset{}, translateAssetRepositoryError(err)
	}
	if exists {
		return model.Asset{}, ErrDuplicateAsset
	}

	var created model.Asset
	err = s.transactionRunner.Run(ec, func(txContext *appcontext.GinContext) error {
		assessment, err := s.assetRepository.CreateAssessment(txContext, model.AssetAssessment{
			CPEReviewStatus: model.AssetCPEReviewStatusNeedsReview,
		})
		if err != nil {
			return err
		}
		asset.AssetAssessmentID = &assessment.ID
		created, err = s.assetRepository.CreateAsset(txContext, asset)
		if err != nil {
			return err
		}
		created.Assessment = &assessment
		return s.recordAssetAudit(txContext, userID, "asset.create", created)
	})
	if err != nil {
		return model.Asset{}, translateAssetRepositoryError(err)
	}
	return created, nil
}

// UpdateAsset validates and updates inventory fields of an existing asset.
func (s *assetServiceImpl) UpdateAsset(ec *appcontext.GinContext, id string, asset model.Asset) (model.Asset, error) {
	asset = normalizeAssetDisplayFields(asset)
	if err := validateAsset(asset); err != nil {
		return model.Asset{}, ErrInvalidAssetData
	}
	userID, err := authenticatedUserID(ec)
	if err != nil {
		return model.Asset{}, err
	}
	asset.ID = id

	var updated model.Asset
	err = s.transactionRunner.Run(ec, func(txContext *appcontext.GinContext) error {
		if err := s.assetRepository.UpdateAsset(txContext, asset); err != nil {
			return err
		}
		var err error
		updated, err = s.assetRepository.FindAsset(txContext, asset)
		if err != nil {
			return err
		}
		return s.recordAssetAudit(txContext, userID, "asset.update", updated)
	})
	if err != nil {
		return model.Asset{}, translateAssetRepositoryError(err)
	}
	return updated, nil
}

// DeleteAsset removes an asset and its dependent data in one transaction.
func (s *assetServiceImpl) DeleteAsset(ec *appcontext.GinContext, id string) (model.Asset, error) {
	userID, err := authenticatedUserID(ec)
	if err != nil {
		return model.Asset{}, err
	}
	var deleted model.Asset
	err = s.transactionRunner.Run(ec, func(txContext *appcontext.GinContext) error {
		var err error
		deleted, err = s.assetRepository.FindAsset(txContext, model.Asset{Model: model.Model{ID: id}})
		if err != nil {
			return err
		}
		if err := s.assetRepository.DeleteRelationships(txContext, deleted); err != nil {
			return err
		}
		if err := s.assetRepository.DeleteAsset(txContext, deleted); err != nil {
			return err
		}
		if deleted.AssetAssessmentID != nil {
			if err := s.assetRepository.DeleteAssessment(txContext, deleted); err != nil {
				return err
			}
		}
		// Preserve the existing policy: deleting an asset also removes its
		// formerly attached vulnerabilities when no active assignments remain.
		if len(deleted.Vulnerabilities) > 0 {
			if err := s.assetRepository.DeleteUnreferencedVulnerabilities(txContext, deleted); err != nil {
				return err
			}
		}
		return s.recordAssetAudit(txContext, userID, "asset.delete", deleted)
	})
	if err != nil {
		return model.Asset{}, translateAssetRepositoryError(err)
	}
	return deleted, nil
}
