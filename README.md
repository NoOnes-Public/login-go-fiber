# Noones Delegated OAuth2 Login — Go + Fiber Skeleton

A minimal Go Fiber application demonstrating Noones Delegated OAuth 2.0 login (Authorization Code + PKCE) with a session-protected member-only area.

- Backend: Go (Fiber)
- Frontend: Simple HTML templates (no JS framework)
- Auth: Noones Delegated Access (OAuth2/OpenID Connect)

Docs: https://dev.noones.com/documentation/delegatedAccess


## Features
- Authorization Code + PKCE login against Noones endpoints
- CSRF protection via `state`
- Session-based auth (HTTP-only cookies; SameSite=Lax)
- Member-only route at `/member`
- Logout endpoint to clear session


## Project structure
```
/ (project root)
├─ main.go                   # Fiber app, routes, OAuth flow, templates
├─ go.mod                    # Go module with deps
├─ views/
│  ├─ layouts/base.html      # Base layout (header/nav/footer)
│  ├─ index.html             # Home
│  ├─ member.html            # Member-only page
│  └─ error.html             # Error page
└─ public/
   └─ style.css              # Minimal styles
```


## Prerequisites
- Go 1.22+
- A Noones application configured with a redirect URI (e.g. `http://localhost:8000/auth/callback`)
- A `.env` file populated with your credentials and endpoints

Example `.env` keys the app expects:
```
AUTHORIZATION_URL=
TOKEN_URL=
USERINFO_URL=
OPENID_CONFIG_URL=
API_GATEWAY_URL=
CLIENT_ID=
CLIENT_SECRET=
REDIRECT_URI=
SCOPE=openid profile email
PORT=8000
```
Note: Keep your real secrets out of version control.


## Run locally
1. Install dependencies and tidy the module:
   ```bash
   go mod tidy
   ```
2. Start the app:
   ```bash
   GOENV=on go run main.go
   ```
3. Open in your browser:
   - http://localhost:8000
   - Click "Login" to authenticate with Noones.

If you see an error about state or callback, confirm your `REDIRECT_URI` in `.env` exactly matches the redirect URI registered in the Noones dashboard.


## How it works (flow)
1. GET `/` — shows a login link if not authenticated.
2. GET `/login` — generates `state` and PKCE verifier, stores them in session, redirects to Noones `AUTHORIZATION_URL` with `code_challenge`.
3. GET `/auth/callback` — validates `state`, exchanges `code` at `TOKEN_URL` (using `code_verifier`), fetches `USERINFO_URL` with the access token, stores a minimal user profile/tokens in session, then redirects to `/member`.
4. GET `/member` — guarded by auth; renders the member page.
5. GET `/logout` — clears the session and redirects home.


## Configuration notes
- `SCOPE` defaults to `openid profile email` if not provided.
- `PORT` defaults to `8000`.
- In production behind HTTPS, set the session cookie to `Secure` in `main.go` and consider an external session store (e.g., Redis) for multi-instance deployments.


## Security considerations
- Cookies are HTTP-only and SameSite=Lax by default.
- CSRF protection is applied to the OAuth redirect via `state`.
- PKCE is enforced for the code flow.
- Do not expose `CLIENT_SECRET` to the frontend or commit real secrets.


## Troubleshooting
- Mismatched redirect URI: Ensure the exact `REDIRECT_URI` in the Noones app and in `.env` are the same (including port and path `/auth/callback`).
- 400/401 on token exchange: Verify `CLIENT_ID`, `CLIENT_SECRET`, and scopes.
- UserInfo failing: Check `USERINFO_URL` and that the access token is valid.


## License
MIT (or your preferred license).