package usecase

import (
	"time"

	"monoops/backend/internal/domain"
)

type HealthUsecase struct {
	startedAt time.Time
	version   string
}

func NewHealthUsecase(startedAt time.Time) *HealthUsecase {
	return &HealthUsecase{startedAt: startedAt}
}

// WithVersion names the running version: monoops-updater waits for the new
// one after an update.
func (u *HealthUsecase) WithVersion(version string) *HealthUsecase {
	u.version = version
	return u
}

func (u *HealthUsecase) Status() domain.Health {
	now := time.Now().UTC()
	return domain.Health{
		Status:    "ok",
		Service:   "monoops",
		Version:   u.version,
		Timestamp: now,
		Uptime:    now.Sub(u.startedAt).Round(time.Second).String(),
	}
}
