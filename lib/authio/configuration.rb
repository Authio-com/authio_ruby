# frozen_string_literal: true

module Authio
  class Configuration
    # Serves sign-in and the signing keys, and issues every session token.
    IDENTITY_URL = "https://identity.authio.com"
    # Authio's hosted sign-in page.
    SIGN_IN_URL = "https://lobby.authio.com"

    # Other Authio hosts that were given as `api_url`. api.authio.com is the
    # management API (the default and the README value up to 0.3.0) and does
    # not serve sign-in; auth-api is an alias of the identity host.
    LEGACY_API_URLS = ["https://api.authio.com", "https://auth-api.authio.com"].freeze

    # @return [String] the host to call, with the legacy ones corrected
    def self.identity_url(url)
      base = JwksVerifier.strip_trailing_slashes(url)
      LEGACY_API_URLS.include?(base) ? IDENTITY_URL : base
    end

    attr_accessor :api_key, :api_url, :publishable_key, :issuer, :audience,
                  :project_id, :sign_in_url, :allow_any_project

    def initialize
      @api_key = ""
      @api_url = IDENTITY_URL
      @sign_in_url = SIGN_IN_URL
      @publishable_key = ""
      @issuer = nil
      @audience = "authio"
      # Tenant binding. auth-core signs every tenant's tokens with one
      # platform key under one fixed issuer/audience, so project_id is the
      # only claim saying a token was minted for you rather than in
      # someone else's Authio project — and sign-up is self-serve, so a
      # valid foreign token is free to obtain. Defaults from the env var
      # the docs already ask for.
      @project_id = ENV["AUTHIO_PROJECT_ID"]&.strip
      @project_id = nil if @project_id == ""
      # Opt out of the project check. Only for tooling that verifies tokens
      # for several Authio projects on purpose.
      @allow_any_project = false
    end

    def effective_issuer
      @issuer || effective_api_url
    end

    def effective_api_url
      self.class.identity_url(@api_url)
    end
  end
end
