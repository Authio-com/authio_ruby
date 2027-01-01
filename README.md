<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/logo-dark.png">
    <img alt="Authio" src=".github/logo-light.png" width="220">
  </picture>
</p>

# authio (Ruby gem)

> Part of **[Authio Lobby](https://authio.com/products/lobby)** —
> Authio's drop-in passwordless authentication. Learn more at
> https://authio.com/products/lobby.

Authio Ruby SDK. Verifies session JWTs against Authio's JWKS, builds hosted
sign-in URLs, and slots into Rails controllers via a `before_action` helper.

## What's new — 2026-05-23 WorkOS-parity sprint

The Authio API gained four new product surfaces this sprint
([`authio_proto`](https://github.com/authio-com/authio_proto)). The Ruby gem already verifies the new JWT
shape end-to-end (`claims["roles"]` and `claims["permissions"]` ride
along on every customer session); idiomatic helpers for the new
write-side endpoints are queued for the next release. Reference docs:

- Embeddable widgets — [docs.authio.com/widgets/overview](https://docs.authio.com/widgets/overview)
- Synchronous Actions — [docs.authio.com/actions/overview](https://docs.authio.com/actions/overview)
  (Sinatra signature verification snippet on
  [docs.authio.com/actions/signature-verification](https://docs.authio.com/actions/signature-verification))
- DCR / CIMD / MCP — [docs.authio.com/concepts/dynamic-client-registration](https://docs.authio.com/concepts/dynamic-client-registration)
- Roles + permissions — [docs.authio.com/concepts/roles-and-permissions](https://docs.authio.com/concepts/roles-and-permissions)

## Install

```ruby
# Gemfile
gem "authio", "~> 0.2"
```

```bash
bundle install
```

## Configure

```ruby
# config/initializers/authio.rb
Authio.configure do |config|
  config.api_key = ENV.fetch("AUTHIO_SECRET_KEY", "")
  config.publishable_key = ENV.fetch("AUTHIO_PUBLISHABLE_KEY", "")
  # Rejects tokens issued to other Authio projects, and is needed to sign in.
  config.project_id = ENV.fetch("AUTHIO_PROJECT_ID")
  # Only if you use a custom sign-in domain:
  # config.sign_in_url = "https://auth.acme.com"
end
```

Token verification needs `project_id`. Without it, `verify_token` raises `Authio::Error` with code `project_id_required` and names the setting and environment variable to set. Only tooling that verifies tokens for several Authio projects on purpose should set `config.allow_any_project = true`.

Sign-in and token checks use `https://identity.authio.com` by default, so you
don't need to set `api_url` or `issuer`. Up to 0.3.0 the default was the
management API (`https://api.authio.com`), which rejected every production
token; that value is now corrected automatically.

## Sign users in

Add your callback URL to the project's allowed redirect list first.

```ruby
class SessionsController < ApplicationController
  def new
    session[:authio_nonce] = SecureRandom.urlsafe_base64(32)
    redirect_to Authio::Client.default.sign_in_url(
      redirect_url: auth_callback_url, state_nonce: session[:authio_nonce],
    ), allow_other_host: true
  end

  def callback
    nonce = session.delete(:authio_nonce)
    return head :bad_request if nonce.blank? || params[:client_state_nonce] != nonce

    tokens = Authio::Client.default.exchange_code(
      code: params[:code], redirect_url: auth_callback_url, client_state_nonce: nonce,
    )
    cookies[:authio_session] = {
      value: tokens["access_token"], httponly: true, secure: true, same_site: :lax,
    }
    redirect_to root_path
  end
end
```

## Use in a Rails controller

```ruby
class ApplicationController < ActionController::Base
  private

  def authenticate_authio!
    token = cookies[:authio_session]
    @authio_session = token.present? ? Authio::Client.default.verify_token(token) : nil
    unless @authio_session
      redirect_to "/auth/sign-in?redirect_url=#{CGI.escape(request.fullpath)}"
    end
  end
  helper_method :authio_session
  attr_reader :authio_session
end

class DashboardController < ApplicationController
  before_action :authenticate_authio!

  def index
    # @authio_session.user_id, @authio_session.org_id, @authio_session.role
  end
end
```

## API

| Method                                            | Description                                       |
| ------------------------------------------------- | ------------------------------------------------- |
| `Authio.configure { |c| ... }`                    | Set project_id / api_key / sign_in_url.           |
| `Authio::Client.default`                          | Shared singleton.                                 |
| `client.verify_token(token)`                      | Verify JWT vs cached JWKS. Returns `Session` or `nil`. |
| `client.sign_in_url(redirect_url:, state_nonce:)` | Build the hosted sign-in URL.                      |
| `client.exchange_code(code:, redirect_url:, client_state_nonce:)` | Exchange the returned code for tokens. |
| `client.start_magic_link(email:, redirect_url:)`  | POST `/v1/auth/magic-link/send`. Useful for tests. |
| `Authio::Passkeys.list_passkeys(...)`             | List passkeys for the signed-in user.               |
| `Authio::Passkeys.rename_passkey(...)`            | Rename a passkey nickname.                          |
| `Authio::Passkeys.revoke_passkey(...)`            | Revoke a passkey.                                   |
| `Authio::Passkeys.enroll_passkey_url(...)`        | Mint register-intent + build hosted-UI enroll URL.  |

`Authio::Session` exposes `session_id`, `user_id`, `org_id`, `role`,
`expires_at`, `claims`, `impersonation?`, `impersonator_email`.

## Passkeys after signup

The Ruby gem does not run WebAuthn ceremonies server-side. After a user
signs up and you have their session access token, redirect them to the
hosted sign-in UI to add a passkey:

```ruby
require "authio"

token = cookies[:authio_session]
api_url = ENV.fetch("AUTHIO_API_URL", "https://identity.authio.com")
project_id = ENV.fetch("AUTHIO_PROJECT_ID")
sign_in_url = ENV.fetch("AUTHIO_SIGN_IN_URL") # hosted UI base, e.g. https://auth.acme.com

# List / rename / revoke (server-side)
devices = Authio::Passkeys.list_passkeys(
  access_token: token,
  project_id: project_id,
  api_url: api_url,
)
Authio::Passkeys.rename_passkey(
  access_token: token,
  project_id: project_id,
  api_url: api_url,
  credential_id: devices.first.id,
  name: "Work Mac",
)

# Enroll — redirect the browser (primary path for Rails apps)
enroll_url = Authio::Passkeys.enroll_passkey_url(
  access_token: token,
  project_id: project_id,
  api_url: api_url,
  sign_in_url: sign_in_url,
  email: current_user.email,
  return_url: request.original_url,
  next: "/account/security",
)
redirect_to enroll_url, allow_other_host: true
```

Lower-level helpers: `mint_passkey_register_intent` and
`build_enroll_passkey_url` when you want to split intent minting from URL
construction.

## Requirements

- Ruby 3.0+
- `jwt` ~> 2.7 (installed automatically)

## License

MIT
