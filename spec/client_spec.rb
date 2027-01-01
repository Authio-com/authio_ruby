# frozen_string_literal: true

require "authio"

RSpec.describe Authio::Client do
  before do
    Authio.reset_configuration!
    Authio.configure do |c|
      c.api_key = "sk_test"
      c.api_url = "https://api.example.test"
      c.publishable_key = "pk_test_xyz"
      c.project_id = "proj_test"
    end
    Authio::Client.reset_default!
  end

  describe "#verify_token" do
    subject(:client) { Authio::Client.new }

    it "raises a configuration error instead of returning nil when no project_id is set" do
      Authio.configuration.project_id = nil
      stub_request(:get, "https://api.example.test/v1/auth/.well-known/jwks.json")
        .to_return(status: 200, body: { keys: [] }.to_json, headers: { "Content-Type" => "application/json" })
      expect { client.verify_token("not-a-real-jwt") }
        .to raise_error(Authio::Error) { |e| expect(e.code).to eq("project_id_required") }
    end

    it "returns nil for an empty token" do
      expect(client.verify_token(nil)).to be_nil
      expect(client.verify_token("")).to be_nil
    end

    it "returns nil for an invalid JWT" do
      stub_request(:get, "https://api.example.test/v1/auth/.well-known/jwks.json")
        .to_return(status: 200, body: { keys: [] }.to_json, headers: { "Content-Type" => "application/json" })
      expect(client.verify_token("not-a-real-jwt")).to be_nil
    end

    it "decodes a stubbed JWKS payload into a Session" do
      verifier = client.instance_variable_get(:@verifier)
      allow(verifier).to receive(:verify).and_return({
        "sub" => "user_123",
        "sid" => "sess_abc",
        "act_org" => "org_xyz",
        "act_role" => "admin",
        "exp" => Time.now.to_i + 3600,
        "iss" => "https://api.example.test",
        "aud" => "authio",
        "custom_claim" => "value",
      })

      session = client.verify_token("anything")
      expect(session).not_to be_nil
      expect(session.user_id).to eq("user_123")
      expect(session.session_id).to eq("sess_abc")
      expect(session.org_id).to eq("org_xyz")
      expect(session.role).to eq("admin")
      expect(session.claims["custom_claim"]).to eq("value")
      expect(session.claims["iss"]).to be_nil
    end
  end

  describe "production defaults" do
    it "uses the identity host for keys and issuer" do
      config = Authio::Configuration.new
      expect(config.effective_api_url).to eq("https://identity.authio.com")
      expect(config.effective_issuer).to eq("https://identity.authio.com")
    end

    it "corrects the hosts older setups were told to use" do
      config = Authio::Configuration.new
      ["https://api.authio.com/", "https://auth-api.authio.com"].each do |url|
        config.api_url = url
        expect(config.effective_api_url).to eq("https://identity.authio.com")
        expect(config.effective_issuer).to eq("https://identity.authio.com")
      end
    end

    it "keeps an explicit issuer and a custom host" do
      config = Authio::Configuration.new
      config.api_url = "https://auth.acme.com"
      config.issuer = "https://identity.authio.com"
      expect(config.effective_api_url).to eq("https://auth.acme.com")
      expect(config.effective_issuer).to eq("https://identity.authio.com")
    end
  end

  describe "hosted sign-in" do
    let(:redirect_url) { "https://app.example/callback?x=1" }

    before { Authio.configuration.project_id = "proj_1" }

    def query(url)
      URI.decode_www_form(URI(url).query).to_h
    end

    it "links to the hosted sign-in page" do
      url = Authio::Client.new.sign_in_url(redirect_url: redirect_url, state_nonce: "n1")
      expect(url).to start_with("https://lobby.authio.com/?")
      expect(query(url)).to eq(
        "project_id" => "proj_1", "redirect_uri" => redirect_url, "client_state_nonce" => "n1",
      )
    end

    it "honours a custom sign-in domain" do
      Authio.configuration.sign_in_url = "https://auth.acme.com/"
      expect(Authio::Client.new.sign_in_url(redirect_url: redirect_url)).to start_with("https://auth.acme.com/?")
    end

    it "needs a project id" do
      Authio.configuration.project_id = nil
      expect { Authio::Client.new.sign_in_url(redirect_url: redirect_url) }
        .to raise_error(Authio::Error, /project id/)
    end

    it "exchanges the returned code for tokens" do
      stub_request(:post, "https://api.example.test/v1/auth/session-handoff/exchange")
        .with(
          body: { code: "c1", redirect_uri: redirect_url, client_state_nonce: "n1" }.to_json,
          headers: { "x-authio-project" => "proj_1", "x-authio-sdk" => "authio-ruby/#{Authio::VERSION}" },
        )
        .to_return(status: 200, body: { access_token: "t" }.to_json)
      result = Authio::Client.new.exchange_code(code: "c1", redirect_url: redirect_url, client_state_nonce: "n1")
      expect(result["access_token"]).to eq("t")
    end

    it "raises the server's error code" do
      stub_request(:post, "https://api.example.test/v1/auth/session-handoff/exchange")
        .to_return(status: 400, body: { code: "invalid_handoff", message: "" }.to_json)
      expect { Authio::Client.new.exchange_code(code: "c1", redirect_url: redirect_url, client_state_nonce: "n1") }
        .to raise_error(Authio::Error) { |e| expect([e.code, e.status]).to eq(["invalid_handoff", 400]) }
    end

    it "sends a magic link to the route auth-core serves" do
      req = stub_request(:post, "https://api.example.test/v1/auth/magic-link/send")
        .with(
          body: { destination: "a@b.co", redirect_uri: redirect_url }.to_json,
          headers: { "x-authio-project" => "proj_1" },
        )
        .to_return(status: 202, body: "{}")
      Authio::Client.new.start_magic_link(email: "a@b.co", redirect_url: redirect_url)
      expect(req).to have_been_requested
    end
  end
end
