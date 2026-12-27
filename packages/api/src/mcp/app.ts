import { localhostHostValidation } from '@modelcontextprotocol/sdk/server/middleware/hostHeaderValidation.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import express from 'express';

import { parseBody } from '@/middleware/bodyParser';
import { orgKeyAuthChain } from '@/middleware/orgApiKeySurface';
import { setBusinessContext } from '@/utils/instrumentation';
import logger from '@/utils/logger';
import rateLimiter, {
  ipOnlyKeyGenerator,
  isNotAuthFailure,
  rateLimiterKeyGenerator,
} from '@/utils/rateLimiter';

import { createServer } from './mcpServer';
import { McpContext } from './tools/types';
import { userAgentClientInfo } from './utils/mcpClient';

// createMcpExpressApp minus its pre-auth JSON parser: bodies are parsed after
// the access key check.
const app = express();
app.use(localhostHostValidation());

const mcpRateLimiter = rateLimiter({
  windowMs: 60 * 1000, // 1 minute
  max: 600, // 10 req/s
  standardHeaders: true,
  legacyHeaders: false,
  keyGenerator: rateLimiterKeyGenerator,
});

// Runs BEFORE authentication (the GET/DELETE 405 handlers below, and in front
// of validateUserAccessKey on POST), so failed key guesses from one origin
// share a bucket (BUG-8) instead of each guess getting its own.
//
// `skipSuccessfulRequests` keeps it a failed-attempt meter rather than a
// second traffic limiter: agents behind one NAT would otherwise share this
// origin budget for successful calls while each stays well inside its own
// `mcpRateLimiter` allowance. Throughput is governed per-user, behind auth.
// `isNotAuthFailure` narrows "failed" to a rejected key: the 405 below goes to
// every client on connect, so counting it would spend the budget on clients
// that hold a valid key.
//
// Because the budget counts *only failures*, 30/min is generous rather than
// tight: a legitimate MCP client essentially never fails authentication — a
// failed bearer means a wrong or revoked key — so legitimate traffic never
// touches this bucket. The ceiling has to sit far below any plausible guessing
// volume (BUG-8's reproduction was 105 garbage bearers in one window), not near
// normal request volume.
const mcpAuthAttemptRateLimiter = rateLimiter({
  windowMs: 60 * 1000,
  max: 30,
  standardHeaders: true,
  legacyHeaders: false,
  skipSuccessfulRequests: true,
  requestWasSuccessful: isNotAuthFailure,
  keyGenerator: ipOnlyKeyGenerator,
});

// This transport is stateless: a fresh server/transport is created per POST, so
// we neither offer a server-initiated SSE stream (GET) nor client-terminable
// sessions (DELETE). Per the Streamable HTTP spec a server that doesn't offer
// these MUST respond 405; SDK clients treat 405 as "not offered, continue"
// whereas any other status (e.g. the SDK's default doomed SSE stream on GET, or
// a 400) aborts the connection. See issue #2686.
//
// OPTIONS is intentionally not handled here: the global CORS middleware in
// api-app.ts short-circuits preflight before this router runs, and it must —
// answering OPTIONS with a 405 would break browser CORS preflight.
const methodNotAllowed = (_req: express.Request, res: express.Response) => {
  res.set('Allow', 'POST').sendStatus(405);
};
app.get('/', mcpAuthAttemptRateLimiter, methodNotAllowed);
app.delete('/', mcpAuthAttemptRateLimiter, methodNotAllowed);

// Fork order: the failed-attempt meter runs before auth, and the throughput
// limiter after it so rateLimiterKeyGenerator can key on the user.
app.post(
  '/',
  mcpAuthAttemptRateLimiter,
  ...orgKeyAuthChain('mcp'),
  mcpRateLimiter,
  ...parseBody,
  async (req, res) => {
    const transport = new StreamableHTTPServerTransport({
      sessionIdGenerator: undefined, // stateless
    });

    const teamId = req.user?.team;

    if (!teamId) {
      logger.warn('MCP request rejected: no teamId');
      res.sendStatus(403);
      return;
    }

    const userId = req.user?._id?.toString();
    if (!userId) {
      logger.warn('MCP request rejected: no userId');
      res.sendStatus(403);
      return;
    }

    const context: McpContext = {
      teamId: teamId.toString(),
      userId,
      // Populated by findUserByAccessKey. Null when the user has no role, which
      // denies every tool: this path always fails closed.
      role: (req.user as any)?.role ?? null,
      mcpClient: userAgentClientInfo(req.get('User-Agent')),
    };

    setBusinessContext({
      'mcp.team.id': context.teamId,
      'mcp.user.id': userId,
    });

    logger.info({ teamId: context.teamId, userId }, 'MCP request received');

    const server = createServer(context);

    try {
      await server.connect(transport);
      await transport.handleRequest(req, res, req.body);
    } finally {
      await server.close();
      await transport.close();
    }
  },
);

export default app;
