package sqlite

import (
	"context"
	"encoding/json"
	"fmt"

	"monoops/backend/ent"
	"monoops/backend/ent/appsetting"
	entsource "monoops/backend/ent/securitysource"
	"monoops/backend/internal/domain"
	"monoops/backend/internal/ports"

	"github.com/google/uuid"
)

var _ ports.SecuritySourceRepository = (*SecuritySourceRepository)(nil)

// SecuritySourceRepository stores the configured security sources.
type SecuritySourceRepository struct {
	client *ent.Client
}

func NewSecuritySourceRepository(client *ent.Client) *SecuritySourceRepository {
	return &SecuritySourceRepository{client: client}
}

func (r *SecuritySourceRepository) SecuritySources(ctx context.Context) ([]domain.SecuritySource, error) {
	records, err := r.client.SecuritySource.Query().Order(entsource.ByName(), entsource.ByID()).All(ctx)
	if err != nil {
		return nil, fmt.Errorf("read security sources: %w", err)
	}
	sources := make([]domain.SecuritySource, 0, len(records))
	for _, record := range records {
		source, err := securitySourceDomain(record)
		if err != nil {
			return nil, err
		}
		sources = append(sources, source)
	}
	return sources, nil
}

func (r *SecuritySourceRepository) SecuritySource(ctx context.Context, id uuid.UUID) (domain.SecuritySource, error) {
	record, err := r.client.SecuritySource.Get(ctx, id)
	if ent.IsNotFound(err) {
		return domain.SecuritySource{}, domain.ErrSecuritySourceNotFound
	}
	if err != nil {
		return domain.SecuritySource{}, fmt.Errorf("read security source: %w", err)
	}
	return securitySourceDomain(record)
}

func (r *SecuritySourceRepository) CreateSecuritySource(ctx context.Context, source domain.SecuritySource, audit domain.AuditEntry) error {
	settings, err := json.Marshal(source.Settings)
	if err != nil {
		return fmt.Errorf("encode security source: %w", err)
	}
	return withTx(ctx, r.client, func(tx *ent.Tx) error {
		count, err := tx.SecuritySource.Query().Count(ctx)
		if err != nil {
			return fmt.Errorf("count security sources: %w", err)
		}
		if count >= domain.MaxSecuritySources {
			return domain.ErrTooManySecuritySources
		}
		if err := tx.SecuritySource.Create().
			SetID(source.ID).SetName(source.Name).SetType(string(source.Type)).SetEnabled(source.Enabled).
			SetSettings(string(settings)).SetSecret(source.SealedSecret).SetPosition(source.Position).
			SetCreatedAt(source.CreatedAt.UTC()).SetUpdatedAt(source.UpdatedAt.UTC()).
			Exec(ctx); err != nil {
			return fmt.Errorf("create security source: %w", err)
		}
		return writeAudit(ctx, tx, audit)
	})
}

func (r *SecuritySourceRepository) UpdateSecuritySource(ctx context.Context, source domain.SecuritySource, audit domain.AuditEntry) error {
	settings, err := json.Marshal(source.Settings)
	if err != nil {
		return fmt.Errorf("encode security source: %w", err)
	}
	return withTx(ctx, r.client, func(tx *ent.Tx) error {
		update := tx.SecuritySource.Update().Where(entsource.ID(source.ID)).
			SetName(source.Name).SetEnabled(source.Enabled).SetSettings(string(settings)).
			SetSecret(source.SealedSecret).SetUpdatedAt(source.UpdatedAt.UTC())
		if source.Position == "" {
			// Otherwise it is left as the collection wrote it, maybe since
			// the source was read.
			update.SetPosition("")
		}
		if err := setSourceState(update, source.SecuritySourceState); err != nil {
			return err
		}
		updated, err := update.Save(ctx)
		if err != nil {
			return fmt.Errorf("update security source: %w", err)
		}
		if updated == 0 {
			return domain.ErrSecuritySourceNotFound
		}
		return writeAudit(ctx, tx, audit)
	})
}

func (r *SecuritySourceRepository) DeleteSecuritySource(ctx context.Context, id uuid.UUID, audit domain.AuditEntry) error {
	return withTx(ctx, r.client, func(tx *ent.Tx) error {
		// The events, counts and decisions go with it (ON DELETE CASCADE).
		deleted, err := tx.SecuritySource.Delete().Where(entsource.ID(id)).Exec(ctx)
		if err != nil {
			return fmt.Errorf("delete security source: %w", err)
		}
		if deleted == 0 {
			return domain.ErrSecuritySourceNotFound
		}
		return writeAudit(ctx, tx, audit)
	})
}

func (r *SecuritySourceRepository) RecordSourceState(ctx context.Context, revision domain.SourceRevision, state domain.SecuritySourceState) error {
	update := r.client.SecuritySource.Update().Where(entsource.ID(revision.ID), entsource.UpdatedAt(revision.UpdatedAt.UTC()))
	if err := setSourceState(update, state); err != nil {
		return err
	}
	if _, err := update.Save(ctx); err != nil {
		return fmt.Errorf("record security source state: %w", err)
	}
	return nil
}

func setSourceState(update *ent.SecuritySourceUpdate, state domain.SecuritySourceState) error {
	update.SetDecisionsTruncated(state.DecisionsTruncated)
	sensor := ""
	if state.Sensor != nil {
		encoded, err := json.Marshal(state.Sensor)
		if err != nil {
			return fmt.Errorf("encode security source sensor: %w", err)
		}
		sensor = string(encoded)
	}
	update.SetSensor(sensor)
	if state.LastReceivedAt == nil {
		update.ClearLastReceivedAt()
	} else {
		update.SetLastReceivedAt(state.LastReceivedAt.UTC())
	}
	if state.LastSuccessAt == nil {
		update.ClearLastSuccessAt()
	} else {
		update.SetLastSuccessAt(state.LastSuccessAt.UTC())
	}
	if state.FailingSince == nil {
		update.ClearFailingSince().ClearLastError().ClearLastErrorStatus()
		return nil
	}
	update.SetFailingSince(state.FailingSince.UTC()).SetLastError(string(state.LastError))
	if state.LastErrorStatus == 0 {
		update.ClearLastErrorStatus()
	} else {
		update.SetLastErrorStatus(state.LastErrorStatus)
	}
	return nil
}

func (r *SecuritySourceRepository) SecurityRetentionDays(ctx context.Context) (*int, error) {
	record, err := r.client.AppSetting.Query().Where(appsetting.SingletonKey(settingsSingletonKey)).Only(ctx)
	if ent.IsNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read settings: %w", err)
	}
	return record.SecurityRetentionDays, nil
}

func (r *SecuritySourceRepository) SetSecurityRetentionDays(ctx context.Context, days int, audit domain.AuditEntry) error {
	return withTx(ctx, r.client, func(tx *ent.Tx) error {
		updated, err := tx.AppSetting.Update().Where(appsetting.SingletonKey(settingsSingletonKey)).SetSecurityRetentionDays(days).Save(ctx)
		if err != nil {
			return fmt.Errorf("update settings: %w", err)
		}
		if updated == 0 {
			if err := tx.AppSetting.Create().SetSingletonKey(settingsSingletonKey).SetSecurityRetentionDays(days).Exec(ctx); err != nil {
				return fmt.Errorf("create settings: %w", err)
			}
		}
		return writeAudit(ctx, tx, audit)
	})
}

func securitySourceDomain(record *ent.SecuritySource) (domain.SecuritySource, error) {
	source := domain.SecuritySource{
		ID: record.ID, Name: record.Name, Type: domain.SecuritySourceType(record.Type), Enabled: record.Enabled,
		SealedSecret: record.Secret, Position: record.Position,
		SecuritySourceState: domain.SecuritySourceState{
			LastSuccessAt: record.LastSuccessAt, LastReceivedAt: record.LastReceivedAt, FailingSince: record.FailingSince, DecisionsTruncated: record.DecisionsTruncated,
		},
		CreatedAt: record.CreatedAt, UpdatedAt: record.UpdatedAt,
	}
	if record.LastError != nil {
		source.LastError = domain.SourceErrorCode(*record.LastError)
	}
	if record.LastErrorStatus != nil {
		source.LastErrorStatus = *record.LastErrorStatus
	}
	if record.Sensor != "" {
		source.Sensor = &domain.SuricataSensor{}
		if err := json.Unmarshal([]byte(record.Sensor), source.Sensor); err != nil {
			return domain.SecuritySource{}, fmt.Errorf("decode the sensor of security source %s: %w", record.ID, err)
		}
	}
	if err := json.Unmarshal([]byte(record.Settings), &source.Settings); err != nil {
		return domain.SecuritySource{}, fmt.Errorf("decode security source %s: %w", record.ID, err)
	}
	return source, nil
}
