package access

import "time"

// routeSessionExpiry is when a session signed in on route ends: the route's
// absolute_timeout, in seconds from now, when that comes before general, the
// end every proxy session has. Zero or less sets none, and no route lengthens a
// session. It is read when the session is created: a later change to the route
// does not move the end of a session that exists.
func routeSessionExpiry(general time.Time, route *ProxyRoute, now time.Time) time.Time {
	if route == nil || route.AbsoluteTimeout <= 0 || int64(route.AbsoluteTimeout) >= int64(general.Sub(now)/time.Second) {
		return general
	}
	return now.Add(time.Duration(route.AbsoluteTimeout) * time.Second)
}
