package service

import (
	"errors"
	"reflect"
	"testing"

	"blackradar/api/model"
	platformdb "blackradar/api/platform/db"
	appcontext "blackradar/api/platform/requestcontext"
	assetrepo "blackradar/api/repository/asset"
	auditservice "blackradar/api/service/audit"
)

func TestAssetWritesShareTransactionContextWithOptionalAudit(t *testing.T) {
	tests := []struct {
		name  string
		run   func(*assetServiceImpl, *appcontext.GinContext) (model.Asset, error)
		calls []string
	}{
		{"create", func(s *assetServiceImpl, ec *appcontext.GinContext) (model.Asset, error) {
			return s.CreateAsset(ec, sampleAsset())
		}, []string{"signature", "create-assessment", "create"}},
		{"update", func(s *assetServiceImpl, ec *appcontext.GinContext) (model.Asset, error) {
			return s.UpdateAsset(ec, "asset-id", sampleAsset())
		}, []string{"update", "find"}},
		{"delete", func(s *assetServiceImpl, ec *appcontext.GinContext) (model.Asset, error) {
			return s.DeleteAsset(ec, "asset-id")
		}, []string{"find", "delete-relationships", "delete", "delete-assessment", "delete-vulnerabilities"}},
	}
	for _, test := range tests {
		for _, audited := range []bool{false, true} {
			name := test.name
			if audited {
				name += "-audited"
			}
			t.Run(name, func(t *testing.T) {
				repo := &fakeAssetRepository{asset: assetWithDependents()}
				svc := newTestAssetService(repo)
				runner := svc.transactionRunner.(*fakeAssetTransaction)
				audit := &fakeAssetAudit{}
				if audited {
					svc.auditService = audit
				}
				ctx := newServiceContext(t, "caller")

				if _, err := test.run(svc, ctx); err != nil {
					t.Fatal(err)
				}
				if runner.calls != 1 || !runner.committed || runner.rolledBack {
					t.Fatalf("expected exactly one successful transaction, got %+v", runner)
				}
				if !reflect.DeepEqual(repo.calls, test.calls) {
					t.Fatalf("expected %v, got %v", test.calls, repo.calls)
				}
				for index, call := range repo.calls {
					if call != "signature" && repo.contexts[index] != runner.context {
						t.Fatalf("%s did not use the transaction context", call)
					}
				}
				if ctx.Database() != nil {
					t.Fatal("transaction context must not replace the original request session")
				}
				if audited && (audit.context != runner.context || audit.input.Action != "asset."+test.name) {
					t.Fatalf("audit must use the same transaction and action: %+v", audit)
				}
			})
		}
	}
}

func TestAssetWriteFailuresStopWorkflowAndRequestRollback(t *testing.T) {
	tests := []struct {
		name, failAt string
		run          func(*assetServiceImpl, *appcontext.GinContext) (model.Asset, error)
	}{
		{"assessment creation", "create-assessment", func(s *assetServiceImpl, ec *appcontext.GinContext) (model.Asset, error) {
			return s.CreateAsset(ec, sampleAsset())
		}},
		{"asset creation", "create", func(s *assetServiceImpl, ec *appcontext.GinContext) (model.Asset, error) {
			return s.CreateAsset(ec, sampleAsset())
		}},
		{"asset update", "update", func(s *assetServiceImpl, ec *appcontext.GinContext) (model.Asset, error) {
			return s.UpdateAsset(ec, "asset-id", sampleAsset())
		}},
		{"reload", "find", func(s *assetServiceImpl, ec *appcontext.GinContext) (model.Asset, error) {
			return s.UpdateAsset(ec, "asset-id", sampleAsset())
		}},
		{"read before deletion", "find", func(s *assetServiceImpl, ec *appcontext.GinContext) (model.Asset, error) {
			return s.DeleteAsset(ec, "asset-id")
		}},
		{"relationship cleanup", "delete-relationships", func(s *assetServiceImpl, ec *appcontext.GinContext) (model.Asset, error) {
			return s.DeleteAsset(ec, "asset-id")
		}},
		{"asset deletion", "delete", func(s *assetServiceImpl, ec *appcontext.GinContext) (model.Asset, error) {
			return s.DeleteAsset(ec, "asset-id")
		}},
		{"assessment cleanup", "delete-assessment", func(s *assetServiceImpl, ec *appcontext.GinContext) (model.Asset, error) {
			return s.DeleteAsset(ec, "asset-id")
		}},
		{"orphan cleanup", "delete-vulnerabilities", func(s *assetServiceImpl, ec *appcontext.GinContext) (model.Asset, error) {
			return s.DeleteAsset(ec, "asset-id")
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			repo := &fakeAssetRepository{asset: assetWithDependents(), failAt: test.failAt}
			svc := newTestAssetService(repo)
			audit := &fakeAssetAudit{}
			svc.auditService = audit
			result, err := test.run(svc, newServiceContext(t, "caller"))
			if !errors.Is(err, ErrAssetDependency) || !errors.Is(err, assetrepo.ErrPersistenceFailure) {
				t.Fatalf("expected translated error preserving cause, got %v", err)
			}
			runner := svc.transactionRunner.(*fakeAssetTransaction)
			if !runner.rolledBack || runner.committed || result.ID != "" {
				t.Fatalf("failed transaction must not return success: %+v, %+v", runner, result)
			}
			if repo.calls[len(repo.calls)-1] != test.failAt || audit.context != nil {
				t.Fatalf("workflow continued after failure: %v", repo.calls)
			}
		})
	}
}

func TestAssetAuditFailureRequestsRollback(t *testing.T) {
	for _, operation := range []string{"create", "update", "delete"} {
		t.Run(operation, func(t *testing.T) {
			svc := newTestAssetService(&fakeAssetRepository{asset: assetWithDependents()})
			cause := errors.New("audit unavailable")
			svc.auditService = &fakeAssetAudit{err: cause}
			ctx := newServiceContext(t, "caller")
			var err error
			switch operation {
			case "create":
				_, err = svc.CreateAsset(ctx, sampleAsset())
			case "update":
				_, err = svc.UpdateAsset(ctx, "asset-id", sampleAsset())
			case "delete":
				_, err = svc.DeleteAsset(ctx, "asset-id")
			}
			if !errors.Is(err, cause) || !errors.Is(err, ErrAssetDependency) || !svc.transactionRunner.(*fakeAssetTransaction).rolledBack {
				t.Fatalf("audit failure must reach transaction runner and service caller: %v", err)
			}
		})
	}
}

func TestAssetWritesRequireRequestDatabaseWithoutAudit(t *testing.T) {
	for _, operation := range []string{"create", "update", "delete"} {
		t.Run(operation, func(t *testing.T) {
			repo := &fakeAssetRepository{}
			svc := NewAssetService(repo) // Real transaction runner, no audit.
			ctx := newServiceContext(t, "caller")
			var err error
			switch operation {
			case "create":
				_, err = svc.CreateAsset(ctx, sampleAsset())
			case "update":
				_, err = svc.UpdateAsset(ctx, "asset-id", sampleAsset())
			case "delete":
				_, err = svc.DeleteAsset(ctx, "asset-id")
			}
			if !errors.Is(err, platformdb.ErrTransactionRequired) {
				t.Fatalf("expected missing database to fail closed, got %v", err)
			}
			for _, call := range repo.calls {
				if call != "signature" {
					t.Fatalf("operation ran outside transaction: %s", call)
				}
			}
		})
	}
}

func TestCreateAssetDiscardsCallerOwnedMetadataAndNormalizesSignature(t *testing.T) {
	repo := &fakeAssetRepository{}
	svc := newTestAssetService(repo)
	input := sampleAsset()
	input.Model = model.Model{ID: "forged-id", UpdatedByID: stringPtr("forged-updater")}
	input.UserID, input.OrganizationID = "forged-user", "forged-org"
	input.AssetAssessmentID = stringPtr("forged-assessment")
	input.Assessment = &model.AssetAssessment{RiskScore: 99, CPEReviewStatus: "accepted"}
	input.Vulnerabilities = []model.Vulnerability{{Title: "forged-vulnerability"}}
	input.VulnerabilityCount = 99
	input.RiskLevel = stringPtr("Critical")
	created, err := svc.CreateAsset(newServiceContext(t, "caller"), input)
	if err != nil {
		t.Fatal(err)
	}
	if repo.saved.ID != "" || repo.saved.UserID != "caller" || repo.saved.OrganizationID != model.SingleOrganizationID ||
		repo.saved.UpdatedByID != nil || repo.saved.Assessment != nil || len(repo.saved.Vulnerabilities) != 0 || repo.saved.VulnerabilityCount != 0 {
		t.Fatalf("unexpected persisted metadata: %+v", repo.saved)
	}
	if created.Assessment == nil || created.Assessment.RiskScore != 0 || created.Assessment.CPEReviewStatus != model.AssetCPEReviewStatusNeedsReview ||
		created.AssetAssessmentID == nil || *created.AssetAssessmentID != created.Assessment.ID {
		t.Fatalf("expected new assessment linked by generated ID, got %+v", created)
	}
	if optionalString(repo.saved.RiskLevel) != "Low" || repo.signature.Name != "asset 1" || repo.signature.Owner != "it" ||
		optionalString(repo.signature.Vendor) != "example vendor" || optionalString(input.Vendor) != "Example Vendor" {
		t.Fatalf("unexpected normalization or mutation: signature=%+v saved=%+v", repo.signature, repo.saved)
	}
}

func TestDeleteAssetWithoutDependentsSkipsOptionalCleanup(t *testing.T) {
	repo := &fakeAssetRepository{asset: model.Asset{Model: model.Model{ID: "asset-id"}}}
	svc := newTestAssetService(repo)
	if _, err := svc.DeleteAsset(newServiceContext(t, "caller"), "asset-id"); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(repo.calls, []string{"find", "delete-relationships", "delete"}) {
		t.Fatalf("unexpected cleanup: %v", repo.calls)
	}
}

func assetWithDependents() model.Asset {
	asset := sampleAsset()
	asset.ID = "asset-id"
	asset.AssetAssessmentID = stringPtr("assessment-id")
	asset.Vulnerabilities = []model.Vulnerability{{Model: model.Model{ID: "vulnerability-id"}}}
	return asset
}

type fakeAssetAudit struct {
	context *appcontext.GinContext
	input   auditservice.EventInput
	err     error
}

func (f *fakeAssetAudit) Record(ec *appcontext.GinContext, input auditservice.EventInput) error {
	f.context, f.input = ec, input
	return f.err
}
