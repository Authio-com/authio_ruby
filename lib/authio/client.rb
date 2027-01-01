# frozen_string_literal: true

require "json"
require "net/http"
require "time"
require "uri"

module Authio
  class Client
    RESERVED_CLAIMS = %w[
      iss sub aud exp iat jti nbf scope scopes sid act_org act_role
      client_id token_type project_id is_impersonation
      impersonator_user_id impersonator_email imp_grant_id
    ].freeze

    def self.default
      @default ||= new(Authio.configuration)
    end

    def self.reset_default!
      @default = nil
    end

    attr_reader :configuration

    def initialize(configuration = Authio.configuration)
      @configuration = configuration
      @verifier = JwksVerifier.new(
        api_url: configuration.effective_api_url,
        issuer: configuration.effective_issuer,
        audience: configuration.audience,
        project_id: configuration.project_id,
        allow_any_project: configuration.allow_any_project == true,
      )
    end

    # Verify an Authio access token. Returns a {Session} or nil when the
    # token is missing / expired / cryptographically invalid.
    def verify_token(token)
      return nil if token.nil? || token.empty?

      begin
        claims = @verifier.verify(token)
      rescue Authio::Error
        raise
      rescue JWT::DecodeError, JWT::VerificationError, JWT::ExpiredSignature, StandardError
        return nil
      end

      merged = claims.reject { |k, _| RESERVED_CLAIMS.include?(k) }
      Session.new(
        session_id: claims["sid"].to_s,
        user_id: claims["sub"].to_s,
        org_id: (claims["act_org"] && !claims["act_org"].empty? ? claims["act_org"] : nil),
        role: (claims["act_role"] && !claims["act_role"].empty? ? claims["act_role"] : nil),
        expires_at: claims["exp"] ? Time.at(claims["exp"]).utc.iso8601 : Time.now.utc.iso8601,
        claims: merged,
        impersonation?: claims["is_impersonation"] == true,
        impersonator_email: claims["impersonator_email"],
      )
    end

    # Build the hosted sign-in URL the browser should send the user to.
    #
    # After sign-in the user returns to `redirect_url` with `?code=…` and
    # `?client_state_nonce=…`; pass both to {#exchange_code}.
    # `redirect_url` must be on the project's allowed redirect list.
    #
    # Pass a random `state_nonce` that you also keep in the user's session,
    # and compare it on return, to refuse a sign-in someone else started.
    def sign_in_url(redirect_url:, state_nonce: nil)
      params = { project_id: require_project_id("sign_in_url"), redirect_uri: redirect_url }
      params[:client_state_nonce] = state_nonce if state_nonce
      base = JwksVerifier.strip_trailing_slashes(configuration.sign_in_url)
      "#{base}/?#{URI.encode_www_form(params)}"
    end

    # Exchange the one-time `code` from the sign-in redirect for tokens.
    # `redirect_url` must be the one given to {#sign_in_url}.
    #
    # @return [Hash] "access_token", "refresh_token", "session_id", "user", …
    def exchange_code(code:, redirect_url:, client_state_nonce:)
      post_json(
        "/v1/auth/session-handoff/exchange",
        { code: code, redirect_uri: redirect_url, client_state_nonce: client_state_nonce },
        error_code: "code_exchange_failed",
      )
    end

    # Email a magic link. Useful for testing.
    def start_magic_link(email:, redirect_url:)
      require_project_id("start_magic_link")
      post_json(
        "/v1/auth/magic-link/send",
        { destination: email, redirect_uri: redirect_url },
        error_code: "magic_link_failed",
      )
    end

    private

    def require_project_id(method)
      id = configuration.project_id.to_s
      return id unless id.empty?

      raise Authio::Error.new(
        code: "project_id_required",
        message: "authio: #{method} needs your project id. Set AUTHIO_PROJECT_ID or config.project_id.",
        status: 0,
      )
    end

    def post_json(path, body, error_code:)
      uri = URI("#{configuration.effective_api_url}#{path}")
      headers = {
        "accept" => "application/json",
        "content-type" => "application/json",
        "x-authio-sdk" => "authio-ruby/#{Authio::VERSION}",
      }
      project_id = configuration.project_id.to_s
      headers["x-authio-project"] = project_id unless project_id.empty?
      req = Net::HTTP::Post.new(uri, headers)
      req.body = JSON.generate(body)
      http = Net::HTTP.new(uri.host, uri.port)
      http.use_ssl = uri.scheme == "https"
      res = http.request(req)
      parsed = parse_object(res.body)
      return parsed if res.is_a?(Net::HTTPSuccess)

      raise Authio::Error.new(
        code: parsed["code"] || error_code,
        message: parsed["message"] || res.body.to_s,
        status: res.code.to_i,
      )
    end

    def parse_object(body)
      parsed = JSON.parse(body.to_s)
      parsed.is_a?(Hash) ? parsed : {}
    rescue JSON::ParserError
      {}
    end
  end
end
