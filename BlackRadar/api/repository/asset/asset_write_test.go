package repository

import (
	"errors"
	"net/http/httptest"
	"strings"
	"testing"

	"blackradar/api/model"
	appcontext "blackradar/api/platform/requestcontext"

	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5/pgconn"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func TestUpdateAssetOnlyWritesInventoryAndNeverInserts(t *testing.T) {
	repo, ec, statements := newAssetSQLTestRepository(t)
	asset := model.Asset{
		Model: model.Model{ID: "asset-id", UpdatedByID: assetTestString("forged-updater")},
		Name:  "Updated", Type: "Server", Owner: "IT", Criticality: "High",
		UserID: "forged-creator", OrganizationID: "forged-organization",
		RiskLevel: assetTestString("forged-risk"), AssetAssessmentID: assetTestString("forged-assessment"),
		Assessment:      &model.AssetAssessment{Model: model.Model{ID: "forged-assessment"}},
		Vulnerabilities: []model.Vulnerability{{Title: "forged-vulnerability"}},
	}

	// A dry run affects no rows, exercising the missing-row branch without a DB.
	if err := repo.UpdateAsset(ec, asset); !errors.Is(err, ErrRecordNotFound) {
		t.Fatalf("expected no matching row, got %v", err)
	}
	if len(*statements) != 1 {
		t.Fatalf("expected one update and no association writes or insert, got %v", *statements)
	}
	sql := (*statements)[0]
	for _, want := range []string{
		`UPDATE "assets"`, `"description"=NULL`, `"operating_system"=NULL`,
		`"vendor"=NULL`, `"product"=NULL`, `"version"=NULL`, `"device_model"=NULL`,
		`"updated_by_id"='caller-id'`, "id = 'asset-id'",
		"organization_id = (SELECT organization_id FROM users WHERE id = 'caller-id')",
		`"assets"."deleted_at" IS NULL`,
	} {
		if !strings.Contains(sql, want) {
			t.Errorf("missing %q in %s", want, sql)
		}
	}
	if strings.Contains(sql, "forged-") || strings.Contains(sql, "INSERT") {
		t.Fatalf("protected fields or upsert leaked into SQL: %s", sql)
	}
}

func TestCreateAssetDoesNotSaveAssociations(t *testing.T) {
	repo, ec, statements := newAssetSQLTestRepository(t)
	_, err := repo.CreateAsset(ec, model.Asset{
		Name: "Asset", AssetAssessmentID: assetTestString("assessment-id"),
		Assessment:      &model.AssetAssessment{CPEReviewStatus: "accepted"},
		Vulnerabilities: []model.Vulnerability{{Title: "must-not-be-created"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(*statements) != 1 || !strings.Contains((*statements)[0], `INSERT INTO "assets"`) {
		t.Fatalf("expected only an asset insert, got %v", *statements)
	}
	if !strings.Contains((*statements)[0], `RETURNING "id"`) {
		t.Fatalf("expected database-generated UUID to be returned: %v", *statements)
	}
}

func TestAssetCleanupUsesScopedSoftDeletes(t *testing.T) {
	tests := []struct {
		name string
		run  func(*AssetRepository, *appcontext.GinContext, model.Asset) error
		want []string
	}{
		{"asset", (*AssetRepository).DeleteAsset, []string{`UPDATE "assets"`, "id = 'asset-id'"}},
		{"relationships", (*AssetRepository).DeleteRelationships, []string{`UPDATE "asset_vulnerabilities"`, "asset_id IN (SELECT id FROM assets", "deleted_at IS NULL"}},
		{"assessment", (*AssetRepository).DeleteAssessment, []string{`UPDATE "asset_assessments"`, "SELECT asset_assessment_id FROM assets WHERE id = 'asset-id'"}},
		{"vulnerabilities", (*AssetRepository).DeleteUnreferencedVulnerabilities, []string{`UPDATE "vulnerabilities"`, "id IN ('vulnerability-id')", "NOT EXISTS", "av.deleted_at IS NULL"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			repo, ec, statements := newAssetSQLTestRepository(t)
			err := test.run(repo, ec, model.Asset{
				Model: model.Model{ID: "asset-id"}, OrganizationID: "forged-org",
				AssetAssessmentID: assetTestString("forged-assessment"),
				Vulnerabilities:   []model.Vulnerability{{Model: model.Model{ID: "vulnerability-id"}}},
			})
			if err != nil && !errors.Is(err, ErrRecordNotFound) {
				t.Fatal(err)
			}
			if len(*statements) != 1 {
				t.Fatalf("expected one statement, got %v", *statements)
			}
			sql := (*statements)[0]
			for _, want := range append(test.want, "organization_id = (SELECT organization_id FROM users WHERE id = 'caller-id')", `"deleted_at"`) {
				if !strings.Contains(sql, want) {
					t.Errorf("missing %q in %s", want, sql)
				}
			}
			if strings.Contains(sql, "forged-") || strings.Contains(sql, "DELETE FROM") {
				t.Fatalf("expected scoped soft deletion: %s", sql)
			}
		})
	}
}

func TestAssetDatabaseErrorsPreserveCauses(t *testing.T) {
	tests := []struct {
		code, constraint string
		want             error
	}{
		{"23505", "assets_pkey", ErrPrimaryKeyViolation},
		{"23503", "", ErrForeignKeyViolation},
		{"23502", "", ErrNotNullViolation},
		{"23514", "", ErrCheckConstraintViolation},
		{"08006", "", ErrPersistenceFailure},
	}
	for _, test := range tests {
		t.Run(test.code, func(t *testing.T) {
			cause := &pgconn.PgError{Code: test.code, ConstraintName: test.constraint}
			err := translateAssetDatabaseError(cause)
			if !errors.Is(err, test.want) || !errors.Is(err, cause) {
				t.Fatalf("expected category %v and original cause, got %v", test.want, err)
			}
		})
	}
}

// Exercise the repository methods against GORM's PostgreSQL SQL builder without
// opening a database connection. Capture all possible writes, including associations.
func newAssetSQLTestRepository(t *testing.T) (*AssetRepository, *appcontext.GinContext, *[]string) {
	t.Helper()
	db, err := gorm.Open(postgres.New(postgres.Config{DSN: "host=localhost user=test dbname=test sslmode=disable"}), &gorm.Config{
		DryRun: true, DisableAutomaticPing: true, SkipDefaultTransaction: true,
		Logger: logger.Default.LogMode(logger.Silent),
	})
	if err != nil {
		t.Fatal(err)
	}
	var statements []string
	capture := func(tx *gorm.DB) {
		statements = append(statements, tx.Dialector.Explain(tx.Statement.SQL.String(), tx.Statement.Vars...))
	}
	for _, err := range []error{
		db.Callback().Create().After("gorm:create").Register("asset-test:capture", capture),
		db.Callback().Update().After("gorm:update").Register("asset-test:capture", capture),
		db.Callback().Delete().After("gorm:delete").Register("asset-test:capture", capture),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
	ctx, _ := gin.CreateTestContext(httptest.NewRecorder())
	ctx.Request = httptest.NewRequest("GET", "/", nil)
	ec := appcontext.NewGinContext(ctx, "asset-sql-test", nil)
	ec.SetUserID("caller-id")
	ec.SetDatabase(db)
	// A nil fallback ensures the actual operation uses the context handle.
	return NewAssetRepository(nil), ec, &statements
}

func assetTestString(value string) *string { return &value }
