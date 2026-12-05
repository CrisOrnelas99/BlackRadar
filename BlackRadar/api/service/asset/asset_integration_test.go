package service

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	commonid "blackradar/api/common/id"
	"blackradar/api/model"
	appcontext "blackradar/api/platform/requestcontext"
	assetrepo "blackradar/api/repository/asset"

	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

// These tests require an already-migrated, disposable PostgreSQL database.
// All fixtures and workflow writes remain inside an outer rollback-only transaction.
func TestAssetIntegrationInventoryUpdatesAndMissingRows(t *testing.T) {
	ec, database := newAssetIntegrationContext(t)
	svc := NewAssetService(assetrepo.NewAssetRepository(nil))
	input := integrationAssetInput(ec, "inventory")
	input.Description = stringPtr("original description")
	input.OperatingSystem = stringPtr("Linux")
	created, err := svc.CreateAsset(ec, input)
	if err != nil {
		t.Fatal(err)
	}
	if created.ID == "" || created.Assessment == nil || created.AssetAssessmentID == nil ||
		*created.AssetAssessmentID != created.Assessment.ID {
		t.Fatalf("expected database-generated asset and assessment IDs: %+v", created)
	}

	// A different creator in the same organization must retain shared access.
	editor := createAssetIntegrationUser(t, database, model.SingleOrganizationID)
	ec.SetUserID(editor.ID)
	input.Description, input.OperatingSystem = nil, nil
	input.UserID, input.OrganizationID = editor.ID, "forged"
	input.RiskLevel = stringPtr("Critical")
	input.AssetAssessmentID = stringPtr("forged")
	updated, err := svc.UpdateAsset(ec, created.ID, input)
	if err != nil {
		t.Fatal(err)
	}
	if updated.Description != nil || updated.OperatingSystem != nil || updated.UserID != created.UserID ||
		updated.OrganizationID != created.OrganizationID || optionalString(updated.RiskLevel) != "Low" ||
		optionalString(updated.AssetAssessmentID) != optionalString(created.AssetAssessmentID) ||
		optionalString(updated.UpdatedByID) != editor.ID {
		t.Fatalf("update changed protected fields or failed to clear optional values: %+v", updated)
	}

	if _, err := svc.DeleteAsset(ec, created.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.UpdateAsset(ec, created.ID, input); !errors.Is(err, ErrAssetNotFound) {
		t.Fatalf("expected update of deleted asset to fail, got %v", err)
	}
	var stored model.Asset
	if err := database.Unscoped().First(&stored, "id = ?", created.ID).Error; err != nil {
		t.Fatal(err)
	}
	if !stored.DeletedAt.Valid {
		t.Fatal("update resurrected a deleted asset")
	}
}

func TestAssetIntegrationRejectsDifferentOrganization(t *testing.T) {
	ec, database := newAssetIntegrationContext(t)
	svc := NewAssetService(assetrepo.NewAssetRepository(nil))
	created, err := svc.CreateAsset(ec, integrationAssetInput(ec, "scope"))
	if err != nil {
		t.Fatal(err)
	}
	orgID, err := commonid.New()
	if err != nil {
		t.Fatal(err)
	}
	org := model.Organization{ID: orgID, Name: "Asset scope test", Slug: "asset-scope-" + orgID}
	if err := database.Create(&org).Error; err != nil {
		t.Fatal(err)
	}
	outsider := createAssetIntegrationUser(t, database, orgID)
	ec.SetUserID(outsider.ID)
	if _, err := svc.GetAsset(ec, created.ID); !errors.Is(err, ErrAssetNotFound) {
		t.Fatalf("cross-organization read: %v", err)
	}
	if _, err := svc.UpdateAsset(ec, created.ID, sampleAsset()); !errors.Is(err, ErrAssetNotFound) {
		t.Fatalf("cross-organization update: %v", err)
	}
	if _, err := svc.DeleteAsset(ec, created.ID); !errors.Is(err, ErrAssetNotFound) {
		t.Fatalf("cross-organization delete: %v", err)
	}
	var stored model.Asset
	if err := database.First(&stored, "id = ?", created.ID).Error; err != nil {
		t.Fatal(err)
	}
	if stored.Name != created.Name {
		t.Fatal("out-of-scope write changed asset")
	}
}

func TestAssetIntegrationCreateAndUpdateRollbackOnAuditFailure(t *testing.T) {
	ec, database := newAssetIntegrationContext(t)
	repo := &assessmentRecordingRepository{AssetRepositoryInterface: assetrepo.NewAssetRepository(nil)}
	svc := NewAssetService(repo)
	cause := errors.New("audit unavailable")
	audit := &fakeAssetAudit{err: cause}
	svc.auditService = audit
	input := integrationAssetInput(ec, "rollback")
	if _, err := svc.CreateAsset(ec, input); !errors.Is(err, cause) {
		t.Fatalf("expected audit failure: %v", err)
	}
	for _, target := range []struct {
		value any
		id    string
	}{
		{&model.Asset{}, *audit.input.ResourceID},
		{&model.AssetAssessment{}, repo.assessment.ID},
	} {
		if err := database.Unscoped().First(target.value, "id = ?", target.id).Error; !errors.Is(err, gorm.ErrRecordNotFound) {
			t.Fatalf("failed create left a persisted row (%s): %v", target.id, err)
		}
	}
	svc.auditService = nil
	created, err := svc.CreateAsset(ec, input)
	if err != nil {
		t.Fatal(err)
	}
	svc.auditService = audit
	input.Description = stringPtr("must roll back")
	if _, err := svc.UpdateAsset(ec, created.ID, input); !errors.Is(err, cause) {
		t.Fatalf("expected audit failure: %v", err)
	}
	var stored model.Asset
	if err := database.First(&stored, "id = ?", created.ID).Error; err != nil {
		t.Fatal(err)
	}
	if stored.Description != nil {
		t.Fatal("failed update was persisted")
	}
}

func TestAssetIntegrationDeleteCleanupAndRollback(t *testing.T) {
	ec, database := newAssetIntegrationContext(t)
	svc := NewAssetService(assetrepo.NewAssetRepository(nil))
	asset, err := svc.CreateAsset(ec, integrationAssetInput(ec, "delete"))
	if err != nil {
		t.Fatal(err)
	}
	other, err := svc.CreateAsset(ec, integrationAssetInput(ec, "remaining"))
	if err != nil {
		t.Fatal(err)
	}
	orphan := model.Vulnerability{OrganizationID: model.SingleOrganizationID, UserID: asset.UserID,
		Title: "Orphan test", Severity: "High", Description: "fixture", Status: "Open"}
	shared := orphan
	shared.Title = "Shared test"
	for _, vulnerability := range []*model.Vulnerability{&orphan, &shared} {
		if err := database.Create(vulnerability).Error; err != nil {
			t.Fatal(err)
		}
	}
	links := []model.AssetVulnerability{
		{AssetID: asset.ID, VulnerabilityID: orphan.ID},
		{AssetID: asset.ID, VulnerabilityID: shared.ID},
		{AssetID: other.ID, VulnerabilityID: shared.ID},
	}
	if err := database.Create(&links).Error; err != nil {
		t.Fatal(err)
	}

	cause := errors.New("audit unavailable")
	svc.auditService = &fakeAssetAudit{err: cause}
	if _, err := svc.DeleteAsset(ec, asset.ID); !errors.Is(err, cause) {
		t.Fatalf("expected audit failure: %v", err)
	}
	for _, target := range []struct {
		value any
		id    string
	}{
		{&model.Asset{}, asset.ID},
		{&model.AssetAssessment{}, *asset.AssetAssessmentID},
		{&model.Vulnerability{}, orphan.ID},
		{&model.Vulnerability{}, shared.ID},
	} {
		if err := database.First(target.value, "id = ?", target.id).Error; err != nil {
			t.Fatalf("delete rollback did not restore %s: %v", target.id, err)
		}
	}
	var count int64
	if err := database.Model(&model.AssetVulnerability{}).Where("asset_id = ?", asset.ID).Count(&count).Error; err != nil {
		t.Fatal(err)
	}
	if count != 2 {
		t.Fatalf("expected both assignments restored, got %d", count)
	}

	svc.auditService = nil
	if _, err := svc.DeleteAsset(ec, asset.ID); err != nil {
		t.Fatal(err)
	}
	for _, target := range []struct {
		value any
		id    string
	}{
		{&model.Asset{}, asset.ID},
		{&model.AssetAssessment{}, *asset.AssetAssessmentID},
		{&model.Vulnerability{}, orphan.ID},
	} {
		if err := database.First(target.value, "id = ?", target.id).Error; !errors.Is(err, gorm.ErrRecordNotFound) {
			t.Fatalf("expected soft deletion of %s: %v", target.id, err)
		}
	}
	if err := database.First(&model.Vulnerability{}, "id = ?", shared.ID).Error; err != nil {
		t.Fatalf("shared vulnerability must remain: %v", err)
	}
	if err := database.Model(&model.AssetVulnerability{}).Where("asset_id = ?", asset.ID).Count(&count).Error; err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatal("deleted asset retained active relationships")
	}
}

func newAssetIntegrationContext(t *testing.T) (*appcontext.GinContext, *gorm.DB) {
	t.Helper()
	databaseURL := os.Getenv("INTEGRATION_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("set INTEGRATION_DATABASE_URL to a migrated disposable PostgreSQL database")
	}
	db, err := gorm.Open(postgres.Open(databaseURL), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	tx := db.WithContext(ctx).Begin()
	if tx.Error != nil {
		t.Fatal(tx.Error)
	}
	t.Cleanup(func() { tx.Rollback() })
	user := createAssetIntegrationUser(t, tx, model.SingleOrganizationID)
	ec := newServiceContext(t, user.ID)
	ec.Request = ec.Request.WithContext(ctx)
	ec.SetDatabase(tx)
	return ec, tx
}

func createAssetIntegrationUser(t *testing.T, database *gorm.DB, organizationID string) model.User {
	t.Helper()
	suffix, err := commonid.New()
	if err != nil {
		t.Fatal(err)
	}
	user := model.User{OrganizationID: organizationID, Username: "asset-test-" + suffix,
		Email: suffix + "@example.test", Role: model.RoleUser, PasswordHash: "test-only"}
	if err := database.Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	return user
}

func integrationAssetInput(ec *appcontext.GinContext, label string) model.Asset {
	asset := sampleAsset()
	userID, _ := ec.UserID()
	asset.Name = label + " " + userID
	return asset
}

type assessmentRecordingRepository struct {
	assetrepo.AssetRepositoryInterface
	assessment model.AssetAssessment
}

func (r *assessmentRecordingRepository) CreateAssessment(ec *appcontext.GinContext, assessment model.AssetAssessment) (model.AssetAssessment, error) {
	created, err := r.AssetRepositoryInterface.CreateAssessment(ec, assessment)
	r.assessment = created
	return created, err
}
