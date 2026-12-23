/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import express from 'express';
import { getClientIp, getErrorMessage, googleOAuthClient, pilotDemoEnabled, resolveGoogleClientId } from '../httpShared.ts';
import { clearanceMetricsSnapshot } from '../clearanceAudit.ts';
import {
  recordAccessLog,
  getAccessLogs,
  getAccessStats,
  clearAccessLogs,
  exportAccessLogsCsv,
  type AccessLog
} from '../accessLogDb.ts';
import {
  globalSessionStore,
  extractSessionToken,
  setSessionCookie,
  clearSessionCookie
} from '../sessionManager.ts';
import type { SessionUser } from '../types/saml.ts';

const AUDIT_OPERATOR_ROLE = 'OPERATOR';
const AUDIT_OPERATOR_PERMISSION = 'AUDIT_LOG_ADMIN';
const RECORDABLE_ACTIONS = new Set<AccessLog['action']>([
  'LOGIN_SUCCESS',
  'SESSION_VALIDATE',
  'LOGOUT',
  'APP_ACCESS',
  'COMPLIANCE_RUN',
  'LOGIN_FAILURE',
]);

/**
 * Demo SAML sessions are CASHIER or STORE_MANAGER. High LoA adults also hold
 * ELEVATED_AUDIT_LOG_EXPORT. Neither of those is an audit operator.
 */
function isAuditOperator(session: SessionUser | undefined): boolean {
  if (!session) return false;
  if (session.role === AUDIT_OPERATOR_ROLE) return true;
  return Array.isArray(session.permissions) && session.permissions.includes(AUDIT_OPERATOR_PERMISSION);
}

function recordableAction(value: unknown): AccessLog['action'] {
  if (typeof value === 'string' && RECORDABLE_ACTIONS.has(value as AccessLog['action'])) {
    return value as AccessLog['action'];
  }
  return 'APP_ACCESS';
}

export function mountAuthRoutes(app: express.Express): void {
  const requireAuth = (req: express.Request, res: express.Response, next: express.NextFunction) => {
    const token = extractSessionToken(req);
    if (!token) {
      res.status(401).json({ error: "Unauthorized access. Valid session required." });
      return;
    }
    const session = globalSessionStore.getSession(token);
    if (!session) {
      res.status(401).json({ error: "Unauthorized access. Valid session required." });
      return;
    }
    req.user = session;
    req.sessionToken = token;
    next();
  };

  const requireAuditOperator = (req: express.Request, res: express.Response, next: express.NextFunction) => {
    if (!isAuditOperator(req.user)) {
      res.status(403).json({ error: "Forbidden. Audit operator role required." });
      return;
    }
    next();
  };

  app.get('/api/metrics', requireAuth, requireAuditOperator, (_req, res) => {
    res.json({ clearance: clearanceMetricsSnapshot() });
  });

  // Expose public OAuth client configuration dynamically from runtime environment / Secret Manager
  app.get("/api/auth/config", (_req, res) => {
    const googleClientId = resolveGoogleClientId(process.env.GOOGLE_CLIENT_ID || process.env.VITE_GOOGLE_CLIENT_ID);
    res.json({ oauthConfigured: Boolean(googleClientId), googleClientId });
  });

  // Provision a server-backed Sandbox / Audit Operator session when pilot demo mode is enabled
  app.post("/api/auth/sandbox-session", async (req, res) => {
    if (process.env.NODE_ENV === 'production' && !pilotDemoEnabled()) {
      res.status(403).json({ success: false, error: "Sandbox operator sessions are disabled in strict production mode." });
      return;
    }

    try {
      const clientIp = getClientIp(req);
      const userAgent = req.headers['user-agent'] || 'Unknown Browser';
      const body = req.body && typeof req.body === 'object' ? (req.body as Record<string, unknown>) : {};
      const requestedEmail = typeof body.email === 'string' && body.email.trim() ? body.email.trim() : 'heinrich.keller@bilanx.ch';
      const requestedName = typeof body.name === 'string' && body.name.trim() ? body.name.trim() : 'Heinrich Keller (Swiss Sovereign Sandbox)';
      const requestedUid = typeof body.uid === 'string' && body.uid.trim() ? body.uid.trim() : 'CHE-DEMO-001';
      const skipCookie = body.skipCookie === true;

      const sandboxUser: SessionUser = {
        uid: requestedUid,
        email: requestedEmail,
        name: requestedName,
        picture: typeof body.picture === 'string' ? body.picture : '',
        authMethod: 'google_identity_services',
        role: AUDIT_OPERATOR_ROLE,
        permissions: [AUDIT_OPERATOR_PERMISSION],
        authenticatedAt: new Date().toISOString(),
        expiresAt: Date.now() + 4 * 60 * 60 * 1000,
        issuer: 'https://bilanx.admin.ch/idp',
      };

      const { token: sessionToken } = globalSessionStore.createSession(sandboxUser);
      if (!skipCookie) {
        setSessionCookie(res, sessionToken);
      }

      const accessRecord = await recordAccessLog({
        userId: sandboxUser.uid,
        email: sandboxUser.email,
        name: sandboxUser.name,
        picture: sandboxUser.picture,
        authMethod: 'guest_audit',
        action: 'SESSION_VALIDATE',
        ipAddress: clientIp,
        userAgent,
        status: 'SUCCESS',
        metadata: {
          mode: 'pilot_sandbox_operator',
          role: AUDIT_OPERATOR_ROLE,
        },
      });

      res.status(200).json({
        success: true,
        user: sandboxUser,
        sessionToken,
        logId: accessRecord.id,
      });
    } catch (err: unknown) {
      console.error("[SandboxSession] Error minting sandbox session:", getErrorMessage(err));
      res.status(500).json({ success: false, error: "Failed to initialize sandbox audit session." });
    }
  });

  // Verify Google Identity Services ID Token / Credential (REM-02 Hardened)
  app.post("/api/auth/verify-google", async (req, res) => {
    try {
      const { credential, clientInfo } = req.body;
      const clientIp = getClientIp(req);
      const userAgent = req.headers['user-agent'] || 'Unknown Browser';

      if (!credential || typeof credential !== 'string') {
        await recordAccessLog({
          userId: 'anonymous',
          email: 'unknown',
          name: 'Anonymous Visitor',
          authMethod: 'google_jwt_verified',
          action: 'LOGIN_FAILURE',
          ipAddress: clientIp,
          userAgent,
          status: 'DENIED',
          metadata: { reason: 'Missing or malformed credential parameter' }
        });
        res.status(400).json({ success: false, error: "Missing credential token in request." });
        return;
      }

      const expectedClientId = resolveGoogleClientId(process.env.GOOGLE_CLIENT_ID || process.env.VITE_GOOGLE_CLIENT_ID);
      if (!expectedClientId) {
        console.error("[GoogleAuth] Configuration Error: GOOGLE_CLIENT_ID is not configured.");
        await recordAccessLog({
          userId: 'system',
          email: 'system@server',
          name: 'System Auth',
          authMethod: 'google_jwt_verified',
          action: 'LOGIN_FAILURE',
          ipAddress: clientIp,
          userAgent,
          status: 'DENIED',
          metadata: { reason: 'Server configuration error: GOOGLE_CLIENT_ID missing' }
        });
        res.status(500).json({ success: false, error: "Google OAuth is not configured on this server." });
        return;
      }

      // Cryptographic verification via official Google OAuth2 Client
      let ticketPayload: any = null;
      try {
        const ticket = await googleOAuthClient.verifyIdToken({
          idToken: credential,
          audience: expectedClientId,
        });
        ticketPayload = ticket.getPayload();
      } catch (verifyErr: unknown) {
        const errorMsg = getErrorMessage(verifyErr);
        console.warn("[GoogleAuth] Cryptographic verification failed:", errorMsg);
        await recordAccessLog({
          userId: 'unverified',
          email: 'unverified@token',
          name: 'Unverified Visitor',
          authMethod: 'google_jwt_verified',
          action: 'LOGIN_FAILURE',
          ipAddress: clientIp,
          userAgent,
          status: 'DENIED',
          metadata: { reason: `Cryptographic token verification failed: ${errorMsg}` }
        });
        res.status(401).json({ success: false, error: "Invalid or expired Google credential token." });
        return;
      }

      if (!ticketPayload || !ticketPayload.sub || !ticketPayload.email) {
        await recordAccessLog({
          userId: ticketPayload?.sub || 'unverified',
          email: ticketPayload?.email || 'unverified@token',
          name: ticketPayload?.name || 'Unverified Visitor',
          authMethod: 'google_jwt_verified',
          action: 'LOGIN_FAILURE',
          ipAddress: clientIp,
          userAgent,
          status: 'DENIED',
          metadata: { reason: 'Missing mandatory sub or email claims in verified token' }
        });
        res.status(401).json({ success: false, error: "Incomplete token claims." });
        return;
      }

      // Verify Google Issuer claim
      const validIssuers = ['accounts.google.com', 'https://accounts.google.com'];
      if (!validIssuers.includes(ticketPayload.iss)) {
        await recordAccessLog({
          userId: ticketPayload.sub,
          email: ticketPayload.email,
          name: ticketPayload.name || 'Untrusted Issuer',
          authMethod: 'google_jwt_verified',
          action: 'LOGIN_FAILURE',
          ipAddress: clientIp,
          userAgent,
          status: 'DENIED',
          metadata: { reason: `Untrusted issuer: ${ticketPayload.iss}` }
        });
        res.status(401).json({ success: false, error: "Untrusted token issuer." });
        return;
      }

      const verifiedUser: SessionUser = {
        uid: ticketPayload.sub,
        email: ticketPayload.email,
        name: ticketPayload.name || ticketPayload.email.split('@')[0],
        picture: ticketPayload.picture,
        authMethod: 'google_jwt_verified',
        role: AUDIT_OPERATOR_ROLE,
        permissions: [AUDIT_OPERATOR_PERMISSION],
        authenticatedAt: new Date().toISOString(),
        expiresAt: Date.now() + 4 * 60 * 60 * 1000, // 4 hours
        issuer: ticketPayload.iss,
      };

      // Record Verified Access into persistent local database
      const accessRecord = await recordAccessLog({
        userId: verifiedUser.uid,
        email: verifiedUser.email,
        name: verifiedUser.name,
        picture: verifiedUser.picture,
        authMethod: 'google_jwt_verified',
        action: 'LOGIN_SUCCESS',
        ipAddress: clientIp,
        userAgent,
        status: 'SUCCESS',
        metadata: {
          issuer: verifiedUser.issuer,
          clientProvidedDetails: clientInfo || null
        }
      });

      const { token: sessionToken } = globalSessionStore.createSession(verifiedUser);
      setSessionCookie(res, sessionToken);

      console.log(`[GoogleAuth] Successfully verified Google credential for ${verifiedUser.email} (UID: ${verifiedUser.uid}). Log ID: ${accessRecord.id}`);

      res.status(200).json({
        success: true,
        user: verifiedUser,
        sessionToken,
        logId: accessRecord.id,
        message: "Google credential verified successfully."
      });

    } catch (err: unknown) {
      console.error("[GoogleAuth] Unexpected error during verification:", getErrorMessage(err));
      res.status(500).json({ success: false, error: "Authentication system error." });
    }
  });

  // =========================================================================
  // 🔐 LOGOUT & SESSION INVALIDATION (REM-02)
  // =========================================================================
  app.post("/api/auth/logout", async (req, res) => {
    try {
      const token = extractSessionToken(req);
      const clientIp = getClientIp(req);
      const userAgent = req.headers['user-agent'] || 'Unknown Browser';

      if (token) {
        const session = globalSessionStore.getSession(token);
        if (session) {
          await recordAccessLog({
            userId: session.uid,
            email: session.email,
            name: session.name,
            picture: session.picture,
            authMethod: session.authMethod as any,
            action: 'LOGOUT',
            ipAddress: clientIp,
            userAgent,
            status: 'SUCCESS',
            metadata: {
              sessionDurationSeconds: Math.floor((Date.now() - new Date(session.authenticatedAt).getTime()) / 1000)
            }
          });
        }
        globalSessionStore.deleteSession(token);
      }

      clearSessionCookie(res);
      res.json({ success: true, message: "Logged out successfully." });
    } catch (err: unknown) {
      console.error("[Auth] Logout error:", getErrorMessage(err));
      res.status(500).json({ success: false, error: "Logout processing failed." });
    }
  });

  // Record runtime user action/access event into Database
  app.post("/api/auth/record-event", async (req, res) => {
    try {
      const token = extractSessionToken(req);
      const session = token ? globalSessionStore.getSession(token) : null;
      if (!token || !session) {
        res.status(401).json({ error: "Unauthorized access. Valid session required." });
        return;
      }

      const body = req.body && typeof req.body === 'object' ? req.body as Record<string, unknown> : {};
      const action = recordableAction(body.action);
      const metadata = body.metadata && typeof body.metadata === 'object' && !Array.isArray(body.metadata)
        ? body.metadata as Record<string, unknown>
        : {};
      const clientIp = getClientIp(req);
      const userAgent = req.headers['user-agent'] || 'Unknown Browser';

      const log = await recordAccessLog({
        userId: session.uid,
        email: session.email,
        name: session.name,
        picture: session.picture,
        authMethod: session.authMethod,
        action,
        ipAddress: clientIp,
        userAgent,
        status: 'SUCCESS',
        metadata
      });

      if (action === 'LOGOUT') {
        globalSessionStore.deleteSession(token);
      }

      res.json({ success: true, log });
    } catch (err: unknown) {
      console.error("[RecordEvent] Error recording log:", getErrorMessage(err));
      res.status(500).json({ error: "Failed to record access event." });
    }
  });

  app.get("/api/access-logs", requireAuth, requireAuditOperator, async (req, res) => {
    res.setHeader('Content-Type', 'application/json');
    try {
      const search = (req.query.search as string) || '';
      const action = (req.query.action as string) || '';
      const limit = parseInt(req.query.limit as string, 10) || 50;
      const offset = parseInt(req.query.offset as string, 10) || 0;

      const result = await getAccessLogs({ search, action, limit, offset });
      res.json(result);
    } catch (err: unknown) {
      console.error("[AccessLogs] Error fetching logs:", getErrorMessage(err));
      res.status(500).json({ error: "Failed to query access logs." });
    }
  });

  // Get Aggregate Access Database Statistics
  app.get("/api/access-logs/stats", requireAuth, async (req, res) => {
    res.setHeader('Content-Type', 'application/json');
    try {
      const stats = await getAccessStats();
      res.json(stats);
    } catch (err: unknown) {
      console.error("[AccessLogs] Error fetching stats:", getErrorMessage(err));
      res.status(500).json({ error: "Failed to compute access statistics." });
    }
  });

  // Export Access Logs to CSV
  app.get("/api/access-logs/export", requireAuth, requireAuditOperator, async (req, res) => {
    try {
      const csv = await exportAccessLogsCsv();
      res.setHeader('Content-Type', 'text/csv');
      res.setHeader('Content-Disposition', `attachment; filename="credentials_hub_access_logs_${Date.now()}.csv"`);
      res.send(csv);
    } catch (err: unknown) {
      console.error("[AccessLogs] Error exporting CSV:", getErrorMessage(err));
      res.status(500).json({ error: "Failed to export logs." });
    }
  });

  // Clear / Reset Access Logs Database
  app.post("/api/access-logs/clear", requireAuth, requireAuditOperator, async (req, res) => {
    try {
      await clearAccessLogs();
      res.json({ success: true, message: "Access logs database cleared successfully." });
    } catch (err: unknown) {
      console.error("[AccessLogs] Error clearing database:", getErrorMessage(err));
      res.status(500).json({ error: "Failed to reset access logs." });
    }
  });
}

