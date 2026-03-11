import jsforce from 'jsforce';
import { ConnectionType, ConnectionConfig, SalesforceCLIResponse } from '../types/connection.js';
import https from 'https';
import http from 'http';
import querystring from 'querystring';
import { exec } from 'child_process';
import { promisify } from 'util';
import * as fs from 'fs';
import * as path from 'path';
import * as os from 'os';
import { randomBytes, createHash } from 'crypto';

const execAsync = promisify(exec);

// ─── OAuth Authorization Code Flow ──────────────────────────────────────────

const TOKEN_STORAGE_PATH = path.join(os.homedir(), '.salesforce-mcp-tokens.json');
const OAUTH_CALLBACK_PORT = 1717;
const OAUTH_CALLBACK_PATH = '/OauthRedirect';
const OAUTH_TIMEOUT_MS = 120_000; // 2 minutes

interface StoredTokens {
  accessToken: string;
  refreshToken: string;
  instanceUrl: string;
  issuedAt: number;
}

function loadStoredTokens(): StoredTokens | null {
  try {
    if (fs.existsSync(TOKEN_STORAGE_PATH)) {
      const data = fs.readFileSync(TOKEN_STORAGE_PATH, 'utf-8');
      return JSON.parse(data) as StoredTokens;
    }
  } catch (e) {
    console.error('[OAuth] Failed to load stored tokens:', e);
  }
  return null;
}

function saveTokens(tokens: StoredTokens): void {
  try {
    fs.writeFileSync(TOKEN_STORAGE_PATH, JSON.stringify(tokens, null, 2), { mode: 0o600 });
    console.error('[OAuth] Tokens saved to', TOKEN_STORAGE_PATH);
  } catch (e) {
    console.error('[OAuth] Failed to save tokens:', e);
  }
}

// ─── PKCE helpers ────────────────────────────────────────────────────────────

function generateCodeVerifier(): string {
  // 32 random bytes → 43-char base64url string (within the 43-128 char requirement)
  return randomBytes(32).toString('base64url');
}

function generateCodeChallenge(verifier: string): string {
  return createHash('sha256').update(verifier).digest('base64url');
}

// ─────────────────────────────────────────────────────────────────────────────

function openBrowser(url: string): void {
  const platform = process.platform;
  const command =
    platform === 'darwin' ? `open "${url}"` :
    platform === 'win32'  ? `start "" "${url}"` :
                            `xdg-open "${url}"`;

  exec(command, (error) => {
    if (error) {
      console.error('[OAuth] Could not open browser automatically. Please visit:', url);
    }
  });
}

async function makeTokenRequest(tokenUrl: URL, body: string): Promise<any> {
  return new Promise((resolve, reject) => {
    const req = https.request(
      {
        method: 'POST',
        hostname: tokenUrl.hostname,
        path: tokenUrl.pathname,
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          'Content-Length': Buffer.byteLength(body),
        },
      },
      (res) => {
        let data = '';
        res.on('data', (chunk) => (data += chunk));
        res.on('end', () => {
          try {
            const parsed = JSON.parse(data);
            if (res.statusCode !== 200) {
              reject(new Error(`Token request failed: ${parsed.error} - ${parsed.error_description}`));
            } else {
              resolve(parsed);
            }
          } catch {
            reject(new Error(`Failed to parse token response: ${data}`));
          }
        });
      },
    );
    req.on('error', reject);
    req.write(body);
    req.end();
  });
}

async function exchangeCodeForTokens(
  code: string,
  clientId: string,
  clientSecret: string,
  instanceUrl: string,
  redirectUri: string,
  codeVerifier: string,
): Promise<StoredTokens> {
  const tokenUrl = new URL('/services/oauth2/token', instanceUrl);
  const body = querystring.stringify({
    grant_type: 'authorization_code',
    code,
    client_id: clientId,
    client_secret: clientSecret,
    redirect_uri: redirectUri,
    code_verifier: codeVerifier,
  });

  const response = await makeTokenRequest(tokenUrl, body);
  return {
    accessToken: response.access_token,
    refreshToken: response.refresh_token,
    instanceUrl: response.instance_url,
    issuedAt: Date.now(),
  };
}

async function refreshAccessToken(
  storedTokens: StoredTokens,
  clientId: string,
  clientSecret: string,
): Promise<StoredTokens> {
  const tokenUrl = new URL('/services/oauth2/token', storedTokens.instanceUrl);
  const body = querystring.stringify({
    grant_type: 'refresh_token',
    refresh_token: storedTokens.refreshToken,
    client_id: clientId,
    client_secret: clientSecret,
  });

  const response = await makeTokenRequest(tokenUrl, body);
  return {
    accessToken: response.access_token,
    // Salesforce may not return a new refresh token — keep the existing one
    refreshToken: response.refresh_token ?? storedTokens.refreshToken,
    instanceUrl: response.instance_url ?? storedTokens.instanceUrl,
    issuedAt: Date.now(),
  };
}

async function launchBrowserOAuthFlow(
  clientId: string,
  clientSecret: string,
  instanceUrl: string,
): Promise<StoredTokens> {
  const redirectUri = `http://localhost:${OAUTH_CALLBACK_PORT}${OAUTH_CALLBACK_PATH}`;

  // Generate PKCE pair — created once per flow and captured in closure
  const codeVerifier = generateCodeVerifier();
  const codeChallenge = generateCodeChallenge(codeVerifier);

  return new Promise((resolve, reject) => {
    const server = http.createServer(async (req, res) => {
      if (!req.url?.startsWith(OAUTH_CALLBACK_PATH)) {
        res.writeHead(404);
        res.end();
        return;
      }

      const urlObj = new URL(req.url, `http://localhost:${OAUTH_CALLBACK_PORT}`);
      const code = urlObj.searchParams.get('code');
      const error = urlObj.searchParams.get('error');

      if (error) {
        const desc = urlObj.searchParams.get('error_description') ?? error;
        res.writeHead(400, { 'Content-Type': 'text/html' });
        res.end(`<html><body><h2>Authentication failed</h2><p>${desc}</p><p>You may close this tab.</p></body></html>`);
        server.close();
        reject(new Error(`OAuth error: ${desc}`));
        return;
      }

      if (!code) {
        res.writeHead(400, { 'Content-Type': 'text/html' });
        res.end(`<html><body><h2>No authorization code received</h2></body></html>`);
        server.close();
        reject(new Error('No authorization code in callback'));
        return;
      }

      try {
        const tokens = await exchangeCodeForTokens(code, clientId, clientSecret, instanceUrl, redirectUri, codeVerifier);
        res.writeHead(200, { 'Content-Type': 'text/html' });
        res.end(
          `<html><body style="font-family:sans-serif;padding:40px">` +
          `<h2>✅ Authenticated successfully!</h2>` +
          `<p>You may close this tab and return to Claude.</p>` +
          `</body></html>`,
        );
        server.close();
        resolve(tokens);
      } catch (e) {
        res.writeHead(500, { 'Content-Type': 'text/html' });
        res.end(`<html><body><h2>Token exchange failed</h2><p>${e instanceof Error ? e.message : String(e)}</p></body></html>`);
        server.close();
        reject(e);
      }
    });

    server.listen(OAUTH_CALLBACK_PORT, 'localhost', () => {
      const authUrl = new URL('/services/oauth2/authorize', instanceUrl);
      authUrl.searchParams.set('response_type', 'code');
      authUrl.searchParams.set('client_id', clientId);
      authUrl.searchParams.set('redirect_uri', redirectUri);
      authUrl.searchParams.set('scope', 'api refresh_token offline_access');
      authUrl.searchParams.set('prompt', 'login');
      authUrl.searchParams.set('code_challenge', codeChallenge);
      authUrl.searchParams.set('code_challenge_method', 'S256');

      console.error('[OAuth] Opening browser for Salesforce login...');
      console.error('[OAuth] If browser does not open, visit:', authUrl.toString());
      openBrowser(authUrl.toString());
    });

    server.on('error', (e: NodeJS.ErrnoException) => {
      if (e.code === 'EADDRINUSE') {
        reject(new Error(
          `Port ${OAUTH_CALLBACK_PORT} is already in use. ` +
          `Make sure no other process (e.g. Salesforce CLI) is using it and try again.`,
        ));
      } else {
        reject(new Error(`OAuth callback server error: ${e.message}`));
      }
    });

    // Bail out if the user doesn't complete login in time
    setTimeout(() => {
      server.close();
      reject(new Error(`OAuth flow timed out after ${OAUTH_TIMEOUT_MS / 1000} seconds`));
    }, OAUTH_TIMEOUT_MS);
  });
}

// ─── Salesforce CLI ──────────────────────────────────────────────────────────

/**
 * Executes the Salesforce CLI command to get org information
 * @returns Parsed response from sf org display --json command
 */
async function getSalesforceOrgInfo(): Promise<SalesforceCLIResponse> {
  try {
    const targetOrg = process.env.SALESFORCE_TARGET_ORG;
    const command = targetOrg
      ? `sf org display --target-org ${targetOrg} --json`
      : `sf org display --json`;

    const cwdLog = process.cwd();
    console.error(`Executing Salesforce CLI command: ${command} in directory: ${cwdLog}`);

    let stdout = '';
    let stderr = '';
    let error: Error | { stdout?: string; stderr?: string } | null = null;
    try {
      const result = await execAsync(command);
      stdout = result.stdout;
      stderr = result.stderr;
    } catch (err: any) {
      error = err;
      stdout = 'stdout' in err ? err.stdout || '' : '';
      stderr = 'stderr' in err ? err.stderr || '' : '';
    }

    console.error('[Salesforce CLI] STDOUT:', stdout);
    if (stderr) {
      console.warn('[Salesforce CLI] STDERR:', stderr);
    }

    let response: SalesforceCLIResponse;
    try {
      response = JSON.parse(stdout);
    } catch (parseErr) {
      throw new Error(`Failed to parse Salesforce CLI JSON output.\nSTDOUT: ${stdout}\nSTDERR: ${stderr}`);
    }

    if (error || response.status !== 0) {
      throw new Error(`Salesforce CLI command failed.\nStatus: ${response.status}\nSTDOUT: ${stdout}\nSTDERR: ${stderr}`);
    }

    if (!response.result || !response.result.accessToken || !response.result.instanceUrl) {
      throw new Error(`Salesforce CLI did not return accessToken and instanceUrl.\nResult: ${JSON.stringify(response.result)}`);
    }

    return response;
  } catch (error) {
    if (error instanceof Error) {
      if (error.message.includes('sf: command not found') || error.message.includes("'sf' is not recognized")) {
        throw new Error('Salesforce CLI (sf) is not installed or not in PATH. Please install the Salesforce CLI to use this authentication method.');
      }
    }
    throw new Error(`Failed to get Salesforce org info: ${error instanceof Error ? error.message : String(error)}`);
  }
}

// ─── Main connection factory ─────────────────────────────────────────────────

/**
 * Creates a Salesforce connection using the configured authentication method.
 * @param config Optional connection configuration
 * @returns Connected jsforce Connection instance
 */
export async function createSalesforceConnection(config?: ConnectionConfig) {
  const connectionType = config?.type ||
    (process.env.SALESFORCE_CONNECTION_TYPE as ConnectionType) ||
    ConnectionType.User_Password;

  const loginUrl = config?.loginUrl ||
    process.env.SALESFORCE_INSTANCE_URL ||
    'https://login.salesforce.com';

  try {
    // ── OAuth 2.0 Authorization Code Flow (browser-based, user identity) ──
    if (connectionType === ConnectionType.OAuth_2_0_Authorization_Code) {
      const clientId = process.env.SALESFORCE_CLIENT_ID;
      const clientSecret = process.env.SALESFORCE_CLIENT_SECRET;

      if (!clientId || !clientSecret) {
        throw new Error(
          'SALESFORCE_CLIENT_ID and SALESFORCE_CLIENT_SECRET are required for OAuth 2.0 Authorization Code Flow',
        );
      }

      console.error('Connecting to Salesforce using OAuth 2.0 Authorization Code Flow');

      let tokens = loadStoredTokens();

      if (tokens) {
        try {
          console.error('[OAuth] Refreshing stored access token...');
          tokens = await refreshAccessToken(tokens, clientId, clientSecret);
          saveTokens(tokens);
          console.error('[OAuth] Token refreshed successfully');
        } catch (e) {
          console.error('[OAuth] Token refresh failed, launching browser re-auth:', e instanceof Error ? e.message : e);
          tokens = null;
        }
      }

      if (!tokens) {
        console.error('[OAuth] No valid tokens found — launching browser OAuth flow...');
        tokens = await launchBrowserOAuthFlow(clientId, clientSecret, loginUrl);
        saveTokens(tokens);
      }

      return new jsforce.Connection({
        instanceUrl: tokens.instanceUrl,
        accessToken: tokens.accessToken,
      });

    // ── OAuth 2.0 Client Credentials Flow (machine-to-machine) ──────────
    } else if (connectionType === ConnectionType.OAuth_2_0_Client_Credentials) {
      const clientId = process.env.SALESFORCE_CLIENT_ID;
      const clientSecret = process.env.SALESFORCE_CLIENT_SECRET;

      if (!clientId || !clientSecret) {
        throw new Error('SALESFORCE_CLIENT_ID and SALESFORCE_CLIENT_SECRET are required for OAuth 2.0 Client Credentials Flow');
      }

      console.error('Connecting to Salesforce using OAuth 2.0 Client Credentials Flow');

      const tokenUrl = new URL('/services/oauth2/token', loginUrl);
      const requestBody = querystring.stringify({
        grant_type: 'client_credentials',
        client_id: clientId,
        client_secret: clientSecret,
      });

      const tokenResponse = await makeTokenRequest(tokenUrl, requestBody);

      return new jsforce.Connection({
        instanceUrl: tokenResponse.instance_url,
        accessToken: tokenResponse.access_token,
      });

    // ── Salesforce CLI ───────────────────────────────────────────────────
    } else if (connectionType === ConnectionType.Salesforce_CLI) {
      console.error('Connecting to Salesforce using Salesforce CLI authentication');

      const orgInfo = await getSalesforceOrgInfo();

      const conn = new jsforce.Connection({
        instanceUrl: orgInfo.result.instanceUrl,
        accessToken: orgInfo.result.accessToken,
      });

      console.error(`Connected to Salesforce org: ${orgInfo.result.username} (${orgInfo.result.alias || 'No alias'})`);
      return conn;

    // ── Username / Password ──────────────────────────────────────────────
    } else {
      const username = process.env.SALESFORCE_USERNAME;
      const password = process.env.SALESFORCE_PASSWORD;
      const token = process.env.SALESFORCE_TOKEN;

      if (!username || !password) {
        throw new Error('SALESFORCE_USERNAME and SALESFORCE_PASSWORD are required for Username/Password authentication');
      }

      console.error('Connecting to Salesforce using Username/Password authentication');

      const conn = new jsforce.Connection({ loginUrl });
      await conn.login(username, password + (token || ''));
      return conn;
    }
  } catch (error) {
    console.error('Error connecting to Salesforce:', error);
    throw error;
  }
}
