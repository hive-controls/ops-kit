package cockpitapi

// SessionRequest is the body of POST RouteSession, the human sign-in of a
// Cockpit server. LoginSecret is the server's login secret, never a bearer
// token. It is always sent, so the zero value serializes as an empty string
// (which a server answers with 401 like any other wrong secret).
//
// The fixed responses are:
//
//   - 204, no body, with a session cookie: signed in.
//   - 400: the body is malformed.
//   - 401: the secret is wrong.
//   - 403: an Origin header is present and is not the server's public origin.
//   - 429, with a Retry-After header in seconds: rate limited.
//   - 501: the server has no login secret configured.
//
// The cookie's name and attributes are not part of this contract. It is
// HttpOnly, so no client reads it; a browser sends it back by itself. A client
// learns whether it is signed in from the full form of Meta at GET RouteMeta,
// not from the cookie. DELETE RouteSession has no body and answers 204.
type SessionRequest struct {
	LoginSecret string `json:"login_secret"`
}
