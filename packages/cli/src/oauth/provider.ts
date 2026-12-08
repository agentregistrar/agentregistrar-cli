import { randomBytes } from "node:crypto";
import type {
  OAuthClientProvider,
  OAuthDiscoveryState,
} from "@modelcontextprotocol/sdk/client/auth.js";
import type {
  OAuthClientInformationMixed,
  OAuthClientMetadata,
  OAuthTokens,
} from "@modelcontextprotocol/sdk/shared/auth.js";
import {
  deleteUpstreamOAuthRecord,
  loadUpstreamOAuthRecord,
  saveUpstreamOAuthRecord,
  type StoredUpstreamOAuthRecord,
} from "./store.js";

export interface OAuthTokenSecretBackend {
  loadTokens(secretRef: string): Promise<OAuthTokens | undefined>;
  saveTokens(targetSlug: string, tokens: OAuthTokens): Promise<string | null>;
}

export interface CreateUpstreamOAuthProviderOptions {
  targetSlug: string;
  serverUrl: string;
  /** True during interactive CLI login (`targets add --oauth`), false inside headless `router`. */
  interactive?: boolean;
  /** Loopback redirect URL (e.g. `http://127.0.0.1:54321/callback`) for interactive auth. */
  redirectUrl?: string;
  /** Optional pre-registered OAuth client_id for servers without RFC 7591 DCR (e.g. Slack, GitHub). */
  clientId?: string;
  /** Optional pre-registered OAuth client_secret for confidential OAuth clients. */
  clientSecret?: string;
  /** Optional SEP-991 Client ID Metadata Document HTTPS URL. */
  clientMetadataUrl?: string;
  /** Optional explicit OAuth scopes to request. */
  scopes?: string[];
  /** Optional explicit CSRF state token. */
  stateToken?: string;
  /** Callback invoked when interactive browser redirect is required. */
  onAuthorizationUrl?: (url: URL) => void | Promise<void>;
  /** Optional vault-backed token persistence hook (e.g. OS Keychain). */
  tokenSecretBackend?: OAuthTokenSecretBackend;
}

export class UpstreamReauthRequiredError extends Error {
  readonly code = "upstream_reauth_required";
  readonly targetSlug: string;
  readonly authorizationUrl?: string;

  constructor(targetSlug: string, authorizationUrl?: string) {
    super(
      `Upstream MCP target '${targetSlug}' requires interactive OAuth re-authentication. ` +
        `Run 'agentregistrar targets auth ${targetSlug}' (or 'agentregistrar targets add ${targetSlug} <url> --oauth') to refresh consent.`,
    );
    this.name = "UpstreamReauthRequiredError";
    this.targetSlug = targetSlug;
    this.authorizationUrl = authorizationUrl;
  }
}

export class AgentRegistrarOAuthProvider implements OAuthClientProvider {
  private readonly targetSlug: string;
  private readonly serverUrl: string;
  private readonly interactive: boolean;
  private readonly _redirectUrl: string;
  private readonly staticClientId?: string;
  private readonly staticClientSecret?: string;
  private readonly _clientMetadataUrl?: string;
  private readonly scopes?: string[];
  private readonly _stateToken: string;
  private readonly onAuthorizationUrl?: (url: URL) => void | Promise<void>;
  private readonly tokenSecretBackend?: OAuthTokenSecretBackend;
  private _lastAuthorizationUrl: URL | null = null;
  private _ephemeralCodeVerifier: string | null = null;

  constructor(options: CreateUpstreamOAuthProviderOptions) {
    this.targetSlug = options.targetSlug;
    this.serverUrl = options.serverUrl;
    this.interactive = options.interactive === true;
    this._redirectUrl = options.redirectUrl ?? "http://127.0.0.1:0/callback";
    this.staticClientId = options.clientId?.trim() || undefined;
    this.staticClientSecret = options.clientSecret || undefined;
    this._clientMetadataUrl = options.clientMetadataUrl;
    this.scopes = options.scopes;
    this._stateToken = options.stateToken ?? randomBytes(24).toString("base64url");
    this.onAuthorizationUrl = options.onAuthorizationUrl;
    this.tokenSecretBackend = options.tokenSecretBackend;
  }

  get redirectUrl(): string {
    return this._redirectUrl;
  }

  get clientMetadataUrl(): string | undefined {
    return this._clientMetadataUrl;
  }

  get clientMetadata(): OAuthClientMetadata {
    return {
      client_name: "Agent Registrar CLI",
      client_uri: "https://agentregistrar.dev",
      redirect_uris: [this._redirectUrl],
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
      token_endpoint_auth_method: this.staticClientSecret ? "client_secret_post" : "none",
      ...(this.scopes && this.scopes.length > 0 ? { scope: this.scopes.join(" ") } : {}),
    };
  }

  get lastAuthorizationUrl(): URL | null {
    return this._lastAuthorizationUrl;
  }

  state(): string {
    return this._stateToken;
  }

  private loadOrCreateRecord(): StoredUpstreamOAuthRecord {
    const existing = loadUpstreamOAuthRecord(this.targetSlug);
    if (existing) {
      return existing;
    }
    return {
      version: 1,
      target_slug: this.targetSlug,
      server_url: this.serverUrl,
      updated_at: new Date().toISOString(),
    };
  }

  async clientInformation(): Promise<OAuthClientInformationMixed | undefined> {
    const rec = loadUpstreamOAuthRecord(this.targetSlug);
    if (!this.interactive) {
      // Never allow headless router flows to trigger Dynamic Client Registration
      // (especially with dummy loopback port 0). Only return cached client_info when
      // a refresh token is also present so the SDK can perform silent token refresh;
      // otherwise fail fast with UpstreamReauthRequiredError before registration.
      const storedTokens = await this.tokens();
      if (!rec?.client_info || !storedTokens?.refresh_token) {
        throw new UpstreamReauthRequiredError(this.targetSlug);
      }
      return rec.client_info;
    }
    if (this.staticClientId) {
      const matchingIssuer =
        rec?.client_info?.client_id === this.staticClientId &&
        "issuer" in rec.client_info &&
        typeof rec.client_info.issuer === "string"
          ? rec.client_info.issuer
          : undefined;
      return {
        client_id: this.staticClientId,
        ...(this.staticClientSecret ? { client_secret: this.staticClientSecret } : {}),
        ...(matchingIssuer ? { issuer: matchingIssuer } : {}),
      } as OAuthClientInformationMixed;
    }
    return rec?.client_info;
  }

  saveClientInformation(clientInformation: OAuthClientInformationMixed): void {
    const existing = loadUpstreamOAuthRecord(this.targetSlug);
    if (!this.interactive && !existing?.client_info) {
      // Never persist a newly dynamically registered client in non-interactive mode.
      throw new UpstreamReauthRequiredError(this.targetSlug);
    }
    const rec = existing ?? this.loadOrCreateRecord();
    const issuerFromClient =
      "issuer" in clientInformation && typeof clientInformation.issuer === "string"
        ? clientInformation.issuer
        : rec.issuer;
    saveUpstreamOAuthRecord(this.targetSlug, {
      ...rec,
      server_url: this.serverUrl,
      ...(issuerFromClient ? { issuer: issuerFromClient } : {}),
      client_info: clientInformation,
    });
  }

  async tokens(): Promise<OAuthTokens | undefined> {
    const rec = loadUpstreamOAuthRecord(this.targetSlug);
    if (!rec) return undefined;
    if (rec.tokens_secret_ref && this.tokenSecretBackend) {
      try {
        const fromVault = await this.tokenSecretBackend.loadTokens(rec.tokens_secret_ref);
        if (fromVault) return fromVault;
      } catch {
        // Fall back to 0600 file record if present.
      }
    }
    return rec.tokens;
  }

  async saveTokens(tokens: OAuthTokens): Promise<void> {
    const rec = this.loadOrCreateRecord();
    const issuerFromTokens =
      "issuer" in tokens && typeof tokens.issuer === "string"
        ? tokens.issuer
        : rec.issuer;

    if (this.tokenSecretBackend) {
      try {
        const ref = await this.tokenSecretBackend.saveTokens(this.targetSlug, tokens);
        if (ref) {
          saveUpstreamOAuthRecord(this.targetSlug, {
            ...rec,
            server_url: this.serverUrl,
            ...(issuerFromTokens ? { issuer: issuerFromTokens } : {}),
            tokens_secret_ref: ref,
            tokens: undefined,
          });
          return;
        }
      } catch {
        // Fall back to 0600 file storage below.
      }
    }

    saveUpstreamOAuthRecord(this.targetSlug, {
      ...rec,
      server_url: this.serverUrl,
      ...(issuerFromTokens ? { issuer: issuerFromTokens } : {}),
      tokens,
    });
  }

  async redirectToAuthorization(authorizationUrl: URL): Promise<void> {
    this._lastAuthorizationUrl = authorizationUrl;
    if (!this.interactive) {
      throw new UpstreamReauthRequiredError(this.targetSlug, authorizationUrl.toString());
    }
    if (this.onAuthorizationUrl) {
      await this.onAuthorizationUrl(authorizationUrl);
    }
  }

  saveCodeVerifier(codeVerifier: string): void {
    if (!this.interactive) {
      throw new UpstreamReauthRequiredError(this.targetSlug);
    }
    this._ephemeralCodeVerifier = codeVerifier;
    const rec = this.loadOrCreateRecord();
    saveUpstreamOAuthRecord(this.targetSlug, {
      ...rec,
      server_url: this.serverUrl,
      code_verifier: codeVerifier,
    });
  }

  codeVerifier(): string {
    if (this._ephemeralCodeVerifier) {
      return this._ephemeralCodeVerifier;
    }
    const rec = loadUpstreamOAuthRecord(this.targetSlug);
    if (rec?.code_verifier) {
      return rec.code_verifier;
    }
    throw new Error("OAuth PKCE code_verifier missing for target " + this.targetSlug);
  }

  discoveryState(): OAuthDiscoveryState | undefined {
    const rec = loadUpstreamOAuthRecord(this.targetSlug);
    return rec?.discovery_state;
  }

  saveDiscoveryState(state: OAuthDiscoveryState): void {
    const rec = this.loadOrCreateRecord();
    saveUpstreamOAuthRecord(this.targetSlug, {
      ...rec,
      server_url: this.serverUrl,
      issuer: state.authorizationServerUrl ?? rec.issuer,
      discovery_state: state,
    });
  }

  invalidateCredentials(
    scope: "all" | "client" | "tokens" | "verifier" | "discovery",
  ): void {
    if (scope === "all") {
      this._ephemeralCodeVerifier = null;
      deleteUpstreamOAuthRecord(this.targetSlug);
      return;
    }
    const rec = loadUpstreamOAuthRecord(this.targetSlug);
    if (!rec) return;
    const next: StoredUpstreamOAuthRecord = { ...rec };
    if (scope === "client") {
      delete next.client_info;
    } else if (scope === "tokens") {
      delete next.tokens;
      delete next.tokens_secret_ref;
    } else if (scope === "verifier") {
      this._ephemeralCodeVerifier = null;
      delete next.code_verifier;
    } else if (scope === "discovery") {
      delete next.discovery_state;
    }
    saveUpstreamOAuthRecord(this.targetSlug, next);
  }
}
