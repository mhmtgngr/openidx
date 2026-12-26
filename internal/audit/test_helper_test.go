package audit

import (
	"testing"

	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/database"
)

// createTestService creates a test service with nil database for unit tests
func createTestService(t *testing.T) *Service {
	logger := zap.NewNop()
	db := &database.PostgresDB{
		// Pool is nil, but methods should handle this gracefully
	}
	return &Service{
		db:     db,
		logger: logger,
	}
}
