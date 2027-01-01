# frozen_string_literal: true

require "base64"
require "jwt/eddsa"
require "securerandom"
require "webmock/rspec"

RSpec.describe Authio::JwksVerifier do
  let(:issuer) { "https://identity.authio.com" }
  let(:audience) { "authio" }
  let(:api_url) { "https://identity.authio.com" }
  let(:signing_key) { Ed25519::SigningKey.new(SecureRandom.random_bytes(32)) }
  let(:kid) { "test-eddsa-kid" }
  let(:jwks) do
    {
      "keys" => [
        {
          "alg" => "EdDSA",
          "crv" => "Ed25519",
          "kid" => kid,
          "kty" => "OKP",
          "use" => "sig",
          "x" => Base64.urlsafe_encode64(signing_key.verify_key.to_bytes, padding: false),
        },
      ],
    }
  end

  before do
    stub_request(:get, "#{api_url}/v1/auth/.well-known/jwks.json")
      .to_return(status: 200, body: jwks.to_json, headers: {"Content-Type" => "application/json"})
  end

  def build_token(claims)
    JWT.encode(
      claims,
      signing_key,
      "EdDSA",
      { kid: kid },
    )
  end

  describe "#verify" do
    it "verifies an EdDSA JWT signed with an OKP JWKS key" do
      token = build_token(
        "sub" => "user_eddsa_test",
        "sid" => "sess_abc",
        "iss" => issuer,
        "aud" => audience,
        "exp" => Time.now.to_i + 3600,
      )

      payload = described_class.new(
        api_url: api_url, issuer: issuer, audience: audience, allow_any_project: true,
      ).verify(token)

      expect(payload["sub"]).to eq("user_eddsa_test")
      expect(payload["sid"]).to eq("sess_abc")
    end

    it "loads production JWKS key shape from identity.authio.com" do
      production_jwks = JSON.parse(
        File.read(File.join(__dir__, "fixtures/production_jwks.json")),
      )
      jwk_set = JWT::JWK::Set.new(production_jwks)
      key = jwk_set.find { |jwk| jwk[:kid] == "iDiV3dwIwc_F" }

      expect(key[:alg]).to eq("EdDSA")
      expect(key[:crv]).to eq("Ed25519")
      expect(key.verify_key).to be_a(Ed25519::VerifyKey)
    end

    it "raises when sub is missing" do
      token = build_token(
        "iss" => issuer,
        "aud" => audience,
        "exp" => Time.now.to_i + 3600,
      )

      expect {
        described_class.new(
          api_url: api_url, issuer: issuer, audience: audience, allow_any_project: true,
        ).verify(token)
      }.to raise_error(/token missing sub/)
    end
  end
end

# ---------------------------------------------------------------------
# Tenant binding (security audit 2026-09-18). Signature + iss + aud prove
# a token came from Authio, not that it was minted for this customer:
# every tenant shares one signing key, issuer and audience.
# ---------------------------------------------------------------------
RSpec.describe "Authio::JwksVerifier tenant binding" do
  let(:issuer) { "https://identity.authio.com" }
  let(:audience) { "authio" }
  let(:api_url) { "https://identity.authio.com" }
  let(:signing_key) { Ed25519::SigningKey.new(SecureRandom.random_bytes(32)) }
  let(:kid) { "test-eddsa-kid" }
  let(:jwks) do
    {
      "keys" => [
        {
          "alg" => "EdDSA", "crv" => "Ed25519", "kid" => kid, "kty" => "OKP", "use" => "sig",
          "x" => Base64.urlsafe_encode64(signing_key.verify_key.to_bytes, padding: false),
        },
      ],
    }
  end

  before do
    stub_request(:get, "#{api_url}/v1/auth/.well-known/jwks.json")
      .to_return(status: 200, body: jwks.to_json, headers: {"Content-Type" => "application/json"})
  end

  def token_for(project_id)
    claims = {
      "sub" => "user_1", "iss" => issuer, "aud" => audience,
      "exp" => Time.now.to_i + 600, "iat" => Time.now.to_i,
    }
    claims["project_id"] = project_id unless project_id.nil?
    JWT.encode(claims, signing_key, "EdDSA", { kid: kid })
  end

  def verifier(project_id)
    Authio::JwksVerifier.new(
      api_url: api_url, issuer: issuer, audience: audience, project_id: project_id,
    )
  end

  it "rejects a token minted in someone else's project" do
    expect { verifier("proj_victim").verify(token_for("proj_attacker")) }
      .to raise_error(/was issued for project/)
  end

  it "rejects a token carrying no project_id at all" do
    expect { verifier("proj_victim").verify(token_for(nil)) }
      .to raise_error(/was issued for project/)
  end

  it "accepts a token minted for the configured project" do
    claims = verifier("proj_victim").verify(token_for("proj_victim"))
    expect(claims["sub"]).to eq("user_1")
  end

  it "refuses to verify when no project_id is configured" do
    expect { verifier(nil).verify(token_for("proj_anyone")) }
      .to raise_error(Authio::Error) { |e|
        expect(e.code).to eq("project_id_required")
        expect(e.message).to include("AUTHIO_PROJECT_ID", "Authio.configuration.project_id")
      }
  end

  it "accepts any project only with the explicit allow_any_project opt-out" do
    v = Authio::JwksVerifier.new(
      api_url: api_url, issuer: issuer, audience: audience, allow_any_project: true,
    )
    expect(v.verify(token_for("proj_anyone"))["sub"]).to eq("user_1")
  end
end
