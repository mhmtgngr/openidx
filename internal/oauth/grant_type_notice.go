package oauth

import (
	"context"
	"sync"

	"github.com/openidx/openidx/internal/common/logsafe"
)

// grantTypeNotices remembers which client and grant pairs were looked at, so
// each is read and reported once in the life of the process.
type grantTypeNotices struct{ seen sync.Map }

// noteUnregisteredGrant logs a token request that succeeded with a grant type
// the client is not registered for (RFC 7591 section 2, grant_types). Today
// only token exchange is refused for it. The others will be in a later
// release; until then this names the applications to correct.
func (s *Service) noteUnregisteredGrant(ctx context.Context, clientID, grantType string) {
	if clientID == "" || grantType == grantTypeTokenExchange {
		return
	}
	if _, seen := s.grantNotices.seen.LoadOrStore(clientID+" "+grantType, true); seen {
		return
	}
	client, err := s.GetClient(ctx, clientID)
	if err != nil {
		s.grantNotices.seen.Delete(clientID + " " + grantType)
		return
	}
	if !grantRegistered(client.GrantTypes, grantType) {
		s.logger.Warn("an application used a grant type it is not registered for; a later release will refuse it: add the grant type to the application",
			logsafe.String("client_id", clientID), logsafe.String("grant_type", grantType))
	}
}

func grantRegistered(registered []string, grantType string) bool {
	if len(registered) == 0 {
		// RFC 7591: a client that names none has authorization_code.
		registered = []string{"authorization_code", "refresh_token"}
	}
	return contains(registered, grantType)
}
