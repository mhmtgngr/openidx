package access

// Open connections end when the access they were admitted on does.
//
// A request and an upgraded connection run in a context that can be cancelled,
// and each is held in this replica's registry for as long as it runs. While it
// runs, everything that admitted it is read again every liveRecheckEvery: the
// session, the user's revocation mark, the account, the route, the idle window
// and, under enforcement, the assignment. A connection whose access has ended is
// closed, and so is one whose access cannot be read within liveCheckBudget: the
// worst case from a cut to the close is the two added together.
//
// The poll needs no signal, so it holds on every replica and for every writer of
// the revocation mark. A request shorter than the period costs nothing.
//
// A person's session is not idle while they are sending: a data frame on a
// WebSocket, or a part of a request body, slides the idle window. What the
// application sends does not.
//
// Cancelling the context ends the upstream call. It does not unblock a write to
// a client that stopped reading, and after an abort in the middle of a body the
// server would end a chunked answer cleanly, so a cut download would look
// whole. The client side is therefore broken too: an upgraded connection is
// closed, and a response under way gets a deadline in the past.

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httputil"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5"
	goredis "github.com/redis/go-redis/v9"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/accessdecision"
	"github.com/openidx/openidx/internal/common/logsafe"
	"github.com/openidx/openidx/internal/common/orgctx"
	"github.com/openidx/openidx/internal/revocation"
)

const (
	liveRecheckEvery = 3 * time.Second
	liveCheckBudget  = 1500 * time.Millisecond
	// liveTouchEvery is how often, at most, what a person sends, on a WebSocket
	// or as a request body, slides their session's idle window.
	liveTouchEvery = 30 * time.Second
)

// Why a connection was cut.
const (
	cutSessionEnded = "session_ended"
	cutMarked       = "revocation_mark"
	cutDisabledUser = "user_disabled"
	cutIdle         = "idle_timeout"
	cutUnassigned   = "not_assigned"
	cutRouteClosed  = "route_closed"
	cutKeyEnded     = "credential_ended"
	cutUnverified   = "unverified"
)

var errAccessCut = errors.New("access to this connection was cut")

// liveRegistry is the connections this replica is carrying.
type liveRegistry struct {
	mu    sync.Mutex
	conns map[*liveConn]struct{}
	// cuts is what was cut and has ended, for the answer to a cut that asks
	// how many connections it closed.
	cuts []liveCut
	id   string // this replica's name among the replicas
}

func (r *liveRegistry) add(lc *liveConn) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.conns == nil {
		r.conns = map[*liveConn]struct{}{}
	}
	r.conns[lc] = struct{}{}
}

func (r *liveRegistry) remove(lc *liveConn) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.conns, lc)
	r.noteCut(lc)
}

// liveConn is one request or upgraded connection. Everything it is judged by is
// copied out of the request when it is registered: the rechecks run on their own
// goroutine, after and beside the handler, and never touch a *gin.Context.
type liveConn struct {
	routeID, host, orgID string
	requireAuth          bool

	// A person's connection has userID, tokenHash, roles and since; a machine's
	// has keyHash; an anonymous one has neither.
	userID, sessionID string
	// loginSessionID is the OpenIDX login session the proxy session was
	// signed in from; empty when it carries none.
	loginSessionID string
	tokenHash      string
	since          revocation.IssuedAt
	roles          []string
	keyHash        string

	cancel     context.CancelCauseFunc
	controller *http.ResponseController
	// deadlines is set on an application host, whose idle bounds move the same
	// deadlines a cut does; a cut then goes through it.
	deadlines *appDeadlines

	idleSeconds atomic.Int64
	lastTouch   atomic.Int64

	mu       sync.Mutex
	timer    *time.Timer
	done     bool   // the handler has returned
	reason   string // why it was cut; empty while it has access
	cutAt    time.Time
	sent     bool     // the response's status has been written
	answered bool     // the refusal is being written in the response's place
	hijacked net.Conn // the client's connection, once upgraded
}

// cut ends the connection, once; the first reason stays.
func (lc *liveConn) cut(reason string) {
	lc.mu.Lock()
	defer lc.mu.Unlock()
	if lc.done || lc.reason != "" {
		return
	}
	lc.reason = reason
	lc.cutAt = time.Now()
	// The client side first: once the context is cancelled the handler runs
	// on, and it must not be able to finish the answer as if it were whole.
	switch {
	case lc.hijacked != nil:
		_ = lc.hijacked.Close()
	case lc.sent:
		lc.breakResponse()
	default:
		// Nothing is written yet, so the refusal can still be; a slow upload
		// is ended.
		lc.breakReads()
	}
	lc.cancel(errAccessCut)
}

// breakResponse ends a response under way so that the client reads an error.
func (lc *liveConn) breakResponse() {
	if lc.deadlines != nil {
		lc.deadlines.breakWrites()
	} else {
		_ = lc.controller.SetWriteDeadline(time.Now())
	}
	lc.breakReads()
}

// breakReads ends a read of the request that is waiting for the client.
func (lc *liveConn) breakReads() {
	if lc.deadlines != nil {
		lc.deadlines.breakReads()
		return
	}
	_ = lc.controller.SetReadDeadline(time.Now())
}

func (lc *liveConn) cutReason() string {
	lc.mu.Lock()
	defer lc.mu.Unlock()
	return lc.reason
}

// finish is called by the handler when it returns: no later cut may touch the
// client's connection, which the server takes back for the next request.
func (lc *liveConn) finish() {
	lc.mu.Lock()
	defer lc.mu.Unlock()
	lc.done = true
	if lc.timer != nil {
		lc.timer.Stop()
	}
}

// cutWriter is the response writer of a connection that can be cut: it notes
// whether the status is written and keeps the client's connection of an upgrade.
type cutWriter struct {
	gin.ResponseWriter
	lc    *liveConn
	touch func()
}

// Unwrap lets http.ResponseController reach the server's writer.
func (w *cutWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// open reports whether the application's answer may still be written.
func (w *cutWriter) open(final bool) bool {
	w.lc.mu.Lock()
	defer w.lc.mu.Unlock()
	if w.lc.reason != "" && !w.lc.answered {
		// The application answered as the cut landed: none of it is sent.
		w.lc.breakResponse()
		return false
	}
	if final {
		w.lc.sent = true
	}
	return true
}

func (w *cutWriter) WriteHeader(code int) {
	if w.open(code >= http.StatusOK) {
		w.ResponseWriter.WriteHeader(code)
	}
}

func (w *cutWriter) Write(p []byte) (int, error) {
	if !w.open(true) {
		return 0, errAccessCut
	}
	return w.ResponseWriter.Write(p)
}

func (w *cutWriter) Flush() {
	if w.open(true) {
		w.ResponseWriter.Flush()
	}
}

func (w *cutWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	w.lc.mu.Lock()
	defer w.lc.mu.Unlock()
	if w.lc.reason != "" {
		return nil, nil, errAccessCut
	}
	conn, brw, err := w.ResponseWriter.Hijack()
	if err != nil {
		return nil, nil, err
	}
	w.lc.hijacked = conn
	return watchClient(conn, w.touch), brw, nil
}

// watchClient calls onData whenever the client sends a WebSocket data frame.
// A nil onData leaves the connection as it is.
func watchClient(conn net.Conn, onData func()) net.Conn {
	if onData == nil {
		return conn
	}
	watched := &activityConn{Conn: conn, onData: onData}
	// ReverseProxy half-closes a connection that can be.
	if half, ok := conn.(interface{ CloseWrite() error }); ok {
		return &activityHalfConn{activityConn: watched, half: half}
	}
	return watched
}

type activityConn struct {
	net.Conn
	frames wsFrames
	onData func()
}

func (c *activityConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 && c.frames.data(p[:n]) {
		c.onData()
	}
	return n, err
}

type activityHalfConn struct {
	*activityConn
	half interface{ CloseWrite() error }
}

func (c *activityHalfConn) CloseWrite() error { return c.half.CloseWrite() }

// wsFrames follows the frame headers of one direction of a WebSocket (RFC 6455
// section 5.2) across reads of any size.
type wsFrames struct {
	header [14]byte
	have   int
	skip   uint64 // payload bytes of the current frame still to come
}

// data reports whether p holds the header of a data frame: continuation, text
// or binary. Ping, pong and close are not data: a server's pings are answered
// by a tab nobody is using.
func (f *wsFrames) data(p []byte) (seen bool) {
	for len(p) > 0 {
		if f.skip > 0 {
			n := uint64(len(p))
			if n > f.skip {
				n = f.skip
			}
			f.skip -= n
			p = p[n:]
			continue
		}
		f.header[f.have] = p[0]
		f.have++
		p = p[1:]
		if f.have < 2 {
			continue
		}
		length, extended := uint64(f.header[1]&0x7f), 0
		switch length {
		case 126:
			extended = 2
		case 127:
			extended = 8
		}
		want := 2 + extended
		if f.header[1]&0x80 != 0 {
			want += 4 // the mask
		}
		if f.have < want {
			continue
		}
		if extended > 0 {
			length = 0
			for _, b := range f.header[2 : 2+extended] {
				length = length<<8 | uint64(b)
			}
		}
		if f.header[0]&0x0f <= 0x2 {
			seen = true
		}
		f.skip, f.have = length, 0
	}
	return seen
}

// serveCuttable makes the upstream call of an admitted request as a connection
// that is cut when the access it was admitted on ends.
func (s *Service) serveCuttable(c *gin.Context, route *ProxyRoute, session *ProxySession, proxy *httputil.ReverseProxy) {
	ctx, cancel := context.WithCancelCause(c.Request.Context())
	defer cancel(nil)

	lc := &liveConn{
		routeID: route.ID, host: c.Request.Host, orgID: route.OrgID, requireAuth: routeAsksSignIn(route),
		cancel: cancel, controller: http.NewResponseController(c.Writer),
	}
	lc.idleSeconds.Store(int64(route.IdleTimeout))
	if d, ok := c.Get(appDeadlinesKey); ok {
		lc.deadlines, _ = d.(*appDeadlines)
	}
	switch {
	case session == nil:
	case session.bearer != "":
		sum := sha256.Sum256([]byte(strings.TrimSpace(strings.TrimPrefix(session.bearer, "Bearer "))))
		lc.keyHash = hex.EncodeToString(sum[:])
		lc.userID = session.UserID
	default:
		lc.userID, lc.sessionID, lc.since = session.UserID, session.ID, session.since
		lc.roles = append([]string(nil), session.Roles...)
		lc.loginSessionID = session.loginSessionID
		if cookie, err := s.proxyCookie(c); err == nil && cookie != "" {
			lc.tokenHash = hashToken(cookie)
		}
	}

	w := &cutWriter{ResponseWriter: c.Writer, lc: lc}
	if lc.tokenHash != "" && strings.EqualFold(c.Request.Header.Get("Upgrade"), "websocket") {
		w.touch = func() { s.touchFromClient(lc) }
	}

	refuse := proxy.ErrorHandler
	proxy.ErrorHandler = func(rw http.ResponseWriter, r *http.Request, err error) {
		if s.answerCut(rw, lc) {
			return
		}
		refuse(rw, r, err)
	}

	s.live.add(lc)
	s.armRecheck(lc, liveRecheckEvery)
	// Deferred: ReverseProxy aborts a body it cannot finish by panicking.
	returned := false
	defer func() {
		lc.finish()
		s.live.remove(lc)
		if reason := lc.cutReason(); reason != "" {
			s.logAuditEvent(c, "proxy_connection_cut", route.ID, "proxy_route", map[string]interface{}{
				"reason": reason, "user_id": lc.userID, "session_id": lc.sessionID,
			})
		}
		// Still panicking. An answer that broke off is aborted once the chain
		// has returned (application_chain.go), so no recovery takes it for a
		// finished one. For any other panic: gin.Recovery dumps the request's
		// headers when it recovers, and masks Authorization alone, so the
		// session cookie and the application's own keys would be logged.
		// Emptied in place, because the request it dumps is a copy that shares
		// this map.
		if !returned {
			p := recover()
			if p == http.ErrAbortHandler && deferAbort(c.Request.Context()) {
				return
			}
			clear(c.Request.Header)
			panic(p)
		}
	}()
	out := c.Request.WithContext(ctx)
	if lc.tokenHash != "" && out.Body != nil && out.Body != http.NoBody {
		// An upload that is still arriving is the person doing something
		// (upload_activity.go).
		out.Body = &activityBody{ReadCloser: out.Body, onData: func() { s.touchFromClient(lc) }}
	}
	proxy.ServeHTTP(w, out)
	returned = true
}

// answerCut writes the refusal in place of an application's answer that a cut
// ended before it began. It reports false when the connection was not cut.
func (s *Service) answerCut(rw http.ResponseWriter, lc *liveConn) bool {
	lc.mu.Lock()
	reason, sent, hijacked := lc.reason, lc.sent, lc.hijacked != nil
	if reason != "" && !sent && !hijacked {
		lc.answered = true
	}
	lc.mu.Unlock()
	if reason == "" {
		return false
	}
	if sent || hijacked {
		return true
	}
	status, message := http.StatusUnauthorized, "access revoked"
	switch reason {
	case cutUnverified:
		status, message = http.StatusServiceUnavailable, "access could not be verified"
	case cutRouteClosed:
		status, message = http.StatusServiceUnavailable, "route is disabled"
	}
	rw.Header().Set("Content-Type", "application/json; charset=utf-8")
	rw.WriteHeader(status)
	if err := json.NewEncoder(rw).Encode(gin.H{"error": message}); err != nil {
		s.logger.Debug("the refusal of a cut request could not be written", zap.Error(err))
	}
	return true
}

func (s *Service) armRecheck(lc *liveConn, after time.Duration) {
	lc.mu.Lock()
	defer lc.mu.Unlock()
	if lc.done || lc.reason != "" {
		return
	}
	lc.timer = time.AfterFunc(after, func() { s.recheck(lc) })
}

// recheck judges a connection again and either cuts it or arms the next look,
// a period after this one started, so a slow check does not stretch the bound.
func (s *Service) recheck(lc *liveConn) {
	start := time.Now()
	if reason := s.judgeWithin(lc); reason != "" {
		lc.cut(reason)
		return
	}
	wait := liveRecheckEvery - time.Since(start)
	if wait < 0 {
		wait = 0
	}
	s.armRecheck(lc, wait)
}

// judgeWithin is judgeLive held to liveCheckBudget: a connection that cannot be
// judged in time is one that cannot be verified.
func (s *Service) judgeWithin(lc *liveConn) string {
	ctx, cancel := context.WithTimeout(orgctx.WithBypassRLS(context.Background()), liveCheckBudget)
	defer cancel()

	// The budget is held here as well as in ctx: a Redis read is bounded by the
	// client's own timeouts and retries, not by the context.
	verdict := make(chan string, 1)
	go func() {
		reason, err := s.judgeLive(ctx, lc)
		if err != nil {
			s.logger.Error("an open connection's access could not be verified; it is closed",
				logsafe.String("route_id", lc.routeID), zap.Error(err))
			reason = cutUnverified
		}
		verdict <- reason
	}()
	select {
	case reason := <-verdict:
		return reason
	case <-ctx.Done():
		s.logger.Error("an open connection's access was not verified in time; it is closed",
			logsafe.String("route_id", lc.routeID))
		return cutUnverified
	}
}

// judgeLive answers why lc's access has ended, or "" while it has not. An error
// means the question could not be answered.
func (s *Service) judgeLive(ctx context.Context, lc *liveConn) (string, error) {
	if s.db == nil || s.db.Pool == nil {
		return "", errors.New("no database")
	}
	var requireAuth, requiresApplication bool
	var idle int
	err := s.db.Pool.QueryRow(ctx,
		//orgscope:ignore proxy data-plane recheck of the route a connection was admitted on, by its primary key; the organization read is compared with the one it was admitted in
		`SELECT COALESCE(require_auth, true), COALESCE(requires_application, false), COALESCE(idle_timeout, 900)
		   FROM proxy_routes
		  WHERE id = $1::uuid AND enabled = true AND host = proxy_route_host($2) AND org_id = $3::uuid`,
		lc.routeID, lc.host, lc.orgID).Scan(&requireAuth, &requiresApplication, &idle)
	if errors.Is(err, pgx.ErrNoRows) {
		return cutRouteClosed, nil
	}
	if err != nil {
		return "", err
	}
	lc.idleSeconds.Store(int64(idle))

	switch {
	case lc.keyHash != "":
		return s.judgeLiveKey(ctx, lc)
	case lc.userID == "":
		// Anonymous: the route is all that admitted it.
		if routeAsksSignIn(&ProxyRoute{RequireAuth: requireAuth, RequiresApplication: requiresApplication}) && !lc.requireAuth {
			return cutRouteClosed, nil
		}
		return "", nil
	}
	return s.judgeLivePerson(ctx, lc, idle, requiresApplication)
}

func (s *Service) judgeLivePerson(ctx context.Context, lc *liveConn, idle int, requiresApplication bool) (string, error) {
	if lc.tokenHash == "" || s.redis == nil || s.redis.Client == nil {
		return "", errors.New("no session to read")
	}
	raw, err := s.redis.Client.Get(ctx, "proxy_session:"+lc.tokenHash).Bytes()
	if errors.Is(err, goredis.Nil) {
		return cutSessionEnded, nil
	}
	if err != nil {
		return "", err
	}
	var blob struct {
		Expires    float64 `json:"expires"`
		LastActive float64 `json:"last_active"`
	}
	if err := json.Unmarshal(raw, &blob); err != nil {
		return "", err
	}
	if time.Now().Unix() > int64(blob.Expires) {
		return cutSessionEnded, nil
	}

	cut, err := revocation.IsUserCutOff(ctx, s.redis.RevocationDB(), lc.userID, lc.since)
	if err != nil {
		return "", err
	}
	if cut {
		return cutMarked, nil
	}
	if lc.loginSessionID != "" {
		ended, err := revocation.IsSessionRevoked(ctx, s.redis.RevocationDB(), lc.loginSessionID)
		if err != nil {
			return "", err
		}
		if ended {
			return cutSessionEnded, nil
		}
	}

	// The row and the account are read besides the mark: they hold a revocation
	// whose session-store delete failed, and a disable that wrote no mark.
	var revoked, enabled bool
	err = s.db.Pool.QueryRow(ctx,
		//orgscope:ignore proxy data-plane recheck; the session by its globally unique token hash, and its own user
		`SELECT COALESCE(ps.revoked, false), COALESCE(u.enabled, false)
		   FROM proxy_sessions ps LEFT JOIN users u ON u.id = ps.user_id
		  WHERE ps.session_token = $1`, lc.tokenHash).Scan(&revoked, &enabled)
	if errors.Is(err, pgx.ErrNoRows) {
		return cutSessionEnded, nil
	}
	if err != nil {
		return "", err
	}
	if revoked {
		return cutSessionEnded, nil
	}
	if !enabled {
		return cutDisabledUser, nil
	}

	var lastActive time.Time
	if blob.LastActive > 0 {
		lastActive = time.Unix(int64(blob.LastActive), 0)
	}
	if isIdleExpired(&ProxyRoute{IdleTimeout: idle}, &ProxySession{LastActiveAt: lastActive}, time.Now()) {
		s.endIdleSession(ctx, lc)
		return cutIdle, nil
	}

	if !s.assignmentBinds(&ProxyRoute{RequiresApplication: requiresApplication}) {
		return "", nil
	}
	return s.judgeLiveAssignment(ctx, lc, requiresApplication)
}

// judgeLiveAssignment asks again, uncached, whether the person is one the
// route's application admits. The situation conditions are not judged: the
// request that carried them is not this moment's.
func (s *Service) judgeLiveAssignment(ctx context.Context, lc *liveConn, requiresApplication bool) (string, error) {
	var appID, appOrg string
	err := s.db.Pool.QueryRow(ctx,
		//orgscope:ignore proxy data-plane recheck of the route's application, as appForRoute reads it
		`SELECT id::text, org_id::text FROM applications WHERE route_id = $1::uuid AND enabled = true ORDER BY id LIMIT 1`,
		lc.routeID).Scan(&appID, &appOrg)
	if errors.Is(err, pgx.ErrNoRows) {
		if requiresApplication {
			return cutUnassigned, nil
		}
		return "", nil
	}
	if err != nil {
		return "", err
	}
	d, err := accessdecision.Evaluate(ctx, s.db, true,
		accessdecision.Subject{UserID: lc.userID, OrgID: appOrg, Roles: lc.roles}, appID)
	if err != nil {
		return "", err
	}
	if !d.Allowed {
		return cutUnassigned, nil
	}
	return "", nil
}

// judgeLiveKey reads a service token again: the key, its account, the route's
// admission of it, and that the route still asks for nothing only a person has.
func (s *Service) judgeLiveKey(ctx context.Context, lc *liveConn) (string, error) {
	var admitted bool
	err := s.db.Pool.QueryRow(ctx,
		//orgscope:ignore data-plane recheck of a credential by its globally unique key_hash, held to the route's organization
		`SELECT EXISTS (
		   SELECT 1 FROM api_keys k
		     JOIN service_accounts sa ON sa.id = k.service_account_id AND sa.org_id = k.org_id
		     JOIN proxy_route_service_accounts r ON r.service_account_id = sa.id AND r.org_id = sa.org_id
		    WHERE k.key_hash = $1 AND k.status = 'active' AND (k.expires_at IS NULL OR k.expires_at > NOW())
		      AND sa.status = 'active' AND r.route_id = $2::uuid AND k.org_id = $3::uuid)`,
		lc.keyHash, lc.routeID, lc.orgID).Scan(&admitted)
	if err != nil {
		return "", err
	}
	if !admitted {
		return cutKeyEnded, nil
	}
	route, err := s.getRouteByID(ctx, lc.routeID)
	if err != nil {
		return "", err
	}
	var appID string
	err = s.db.Pool.QueryRow(ctx,
		//orgscope:ignore proxy data-plane recheck of the route's application, as appForRoute reads it
		`SELECT id::text FROM applications WHERE route_id = $1::uuid AND enabled = true ORDER BY id LIMIT 1`,
		lc.routeID).Scan(&appID)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return "", err
	}
	if routeNeedsAPerson(route, appID) != "" {
		return cutKeyEnded, nil
	}
	return "", nil
}

// endIdleSession ends a session an open connection found idle, as
// revokeIdleProxySession does for a request.
func (s *Service) endIdleSession(ctx context.Context, lc *liveConn) {
	if err := s.redis.Client.Del(ctx, "proxy_session:"+lc.tokenHash).Err(); err != nil {
		s.logger.Error("an idle session could not be removed from the session store",
			logsafe.String("session_id", lc.sessionID), zap.Error(err))
	}
	if _, err := s.db.Pool.Exec(ctx,
		//orgscope:ignore data-plane revoke of the idle session by its globally unique token hash
		"UPDATE proxy_sessions SET revoked=true WHERE session_token=$1", lc.tokenHash); err != nil {
		s.logger.Error("idle-timeout revocation could not mark the session revoked",
			logsafe.String("session_id", lc.sessionID), zap.Error(err))
	}
}

// touchFromClient slides the idle window for what a person sends, at most every
// liveTouchEvery, or three times within a shorter idle timeout.
func (s *Service) touchFromClient(lc *liveConn) {
	every := liveTouchEvery
	if third := time.Duration(lc.idleSeconds.Load()) * time.Second / 3; third > 0 && third < every {
		every = third
	}
	now, last := time.Now().UnixNano(), lc.lastTouch.Load()
	if now-last < int64(every) || !lc.lastTouch.CompareAndSwap(last, now) {
		return
	}
	go s.touchSessionByHash(lc.tokenHash)
}

// touchSessionByHash stamps the session's activity, in the blob the idle window
// is enforced from and in the row the sessions list shows.
func (s *Service) touchSessionByHash(tokenHash string) {
	ctx, cancel := context.WithTimeout(orgctx.WithBypassRLS(context.Background()), liveCheckBudget)
	defer cancel()
	key := "proxy_session:" + tokenHash
	raw, err := s.redis.Client.Get(ctx, key).Bytes()
	if err != nil {
		return
	}
	var m map[string]interface{}
	if json.Unmarshal(raw, &m) != nil {
		return
	}
	m["last_active"] = time.Now().Unix()
	stamped, err := json.Marshal(m)
	if err != nil {
		return
	}
	// SetXX: a session ended between the read and this write stays ended.
	if err := s.redis.Client.SetXX(ctx, key, stamped, goredis.KeepTTL).Err(); err != nil {
		s.logger.Debug("a session's activity could not be stamped", zap.Error(err))
		return
	}
	//silentwrite:ok the idle window is enforced from the Redis blob stamped above; this column is only the "Last active" of the admin sessions list
	_, _ = s.db.Pool.Exec(ctx,
		//orgscope:ignore proxy data-plane activity heartbeat by the session's globally unique token hash
		"UPDATE proxy_sessions SET last_active_at=NOW() WHERE session_token=$1", tokenHash)
	sid, _ := m["sid"].(string)
	s.markLoginSessionUsed(ctx, sid)
}
