// Package repository defines the asset persistence contract consumed by asset services.
package repository

import (
	"blackradar/api/common/pagination"
	"blackradar/api/model"
	appcontext "blackradar/api/platform/requestcontext"
)

// AssetRepositoryInterface uses the database or transaction supplied through
// context. Services own validation and multi-step atomicity.
type AssetRepositoryInterface interface {
	/*
		FindByUser returns a deterministic page of active assets in userID's
		organization. The service supplies the authenticated user and validated
		list options. Database failures return ErrPersistenceFailure.
	*/
	FindByUser(ec *appcontext.GinContext, userID string, query model.AssetListQuery) (pagination.Page[model.Asset], error)

	/*
		SummarizeByUser returns aggregate counts for active assets in the
		authenticated userID's organization, or ErrPersistenceFailure.
	*/
	SummarizeByUser(ec *appcontext.GinContext, userID string) (model.AssetSummary, error)

	/*
		FindAsset reads asset.ID in the authenticated caller's organization,
		including its active assessment and vulnerability relationships. Other
		input fields do not affect scope. Missing rows return ErrRecordNotFound;
		database failures return ErrPersistenceFailure.
	*/
	FindAsset(ec *appcontext.GinContext, asset model.Asset) (model.Asset, error)

	/*
		ExistsBySignature checks the service-normalized identifying fields in
		the authenticated caller's organization. It does not normalize or validate
		business input. Database failures return ErrPersistenceFailure.
	*/
	ExistsBySignature(ec *appcontext.GinContext, asset model.Asset) (bool, error)

	/*
		CreateAssessment inserts a service-initialized assessment and returns its
		generated metadata. The caller must include this and CreateAsset in the
		same context-carried transaction. Constraint failures retain repository
		sentinels; other database failures return ErrPersistenceFailure.
	*/
	CreateAssessment(ec *appcontext.GinContext, assessment model.AssetAssessment) (model.AssetAssessment, error)

	/*
		CreateAsset inserts a validated, service-initialized asset, with trusted
		ownership and an already-persisted assessment ID. Associations are not
		saved implicitly. Returns generated metadata or repository constraint /
		persistence errors; does not manage the caller's transaction.
	*/
	CreateAsset(ec *appcontext.GinContext, asset model.Asset) (model.Asset, error)

	/*
		UpdateAsset writes inventory columns of asset.ID in the authenticated
		caller's organization, including null optional values. Identity, ownership,
		risk and associations are preserved; updater metadata comes from context.
		Never inserts. Missing rows return ErrRecordNotFound; failures retain
		repository constraint / persistence sentinels.
	*/
	UpdateAsset(ec *appcontext.GinContext, asset model.Asset) error

	/*
		DeleteAsset soft-deletes asset.ID in the authenticated caller's
		organization, without related cleanup. Missing rows return
		ErrRecordNotFound; database failures return ErrPersistenceFailure.
	*/
	DeleteAsset(ec *appcontext.GinContext, asset model.Asset) error

	/*
		DeleteRelationships soft-deletes active assignments for the scoped,
		active asset.ID. The service calls it before DeleteAsset in the same
		transaction. Database failures return ErrPersistenceFailure.
	*/
	DeleteRelationships(ec *appcontext.GinContext, asset model.Asset) error

	/*
		DeleteAssessment soft-deletes the assessment referenced by asset.ID in
		the caller's organization, including after the asset is soft-deleted.
		The stored foreign key is authoritative. Database failures return
		ErrPersistenceFailure; the service owns cleanup policy and atomicity.
	*/
	DeleteAssessment(ec *appcontext.GinContext, asset model.Asset) error

	/*
		DeleteUnreferencedVulnerabilities conditionally soft-deletes the supplied
		asset's vulnerability IDs in the caller's organization only when no
		active assignments remain. The service supplies the loaded pre-delete
		snapshot and decides when cleanup applies. Uses the caller's transaction;
		database failures return ErrPersistenceFailure.
	*/
	DeleteUnreferencedVulnerabilities(ec *appcontext.GinContext, asset model.Asset) error
}
