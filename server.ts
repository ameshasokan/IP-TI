import 'dotenv/config';
import express from 'express';
import net from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  classifyReservedIp,
  getActiveCacheEntryCount,
  lookupIpIntelligence,
} from './server/ipIntelligence.ts';
import {
  getApiUsageSnapshot,
  probeLiveProviderQuotas,
  resetUsageCounters,
} from './server/apiUsage.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PORT = 3000;

async function startServer() {
  const app = express();
  app.set('trust proxy', 1);
  app.disable('x-powered-by');
  app.use(express.json({ limit: '16kb' }));

  // Health endpoint
  app.get('/api/health', (_req, res) => {
    res.json({ ok: true });
  });

  // Detect caller's public IP safely
  app.get('/api/my-ip', async (req, res) => {
    try {
      const forwarded = req.headers['x-forwarded-for'];
      const candidateRaw =
        typeof forwarded === 'string'
          ? forwarded.split(',')[0].trim()
          : req.socket.remoteAddress ?? '';

      const cleaned = candidateRaw.replace(/^::ffff:/, '');
      if (net.isIP(cleaned) && !classifyReservedIp(cleaned).isReserved) {
        return res.json({ ip: cleaned });
      }

      // Fallback when running behind local loopback / private proxy
      const ext = await fetch('https://ipwho.is/', {
        signal: AbortSignal.timeout(4500),
        headers: { 'User-Agent': 'MeridianTI-Workbench/1.0' },
      });
      if (ext.ok) {
        const json = (await ext.json()) as { ip?: string; success?: boolean };
        if (json.ip && net.isIP(json.ip)) {
          return res.json({ ip: json.ip });
        }
      }

      return res.status(502).json({ error: 'Unable to determine public IP address.' });
    } catch {
      return res.status(502).json({ error: 'Unable to determine public IP address.' });
    }
  });

  // Main Threat Intelligence lookup route
  app.get('/api/lookup', async (req, res) => {
    const rawTarget = typeof req.query.target === 'string' ? req.query.target : '';
    const refresh = req.query.refresh === 'true' || req.query.refresh === '1';

    if (!rawTarget.trim()) {
      return res.status(400).json({ error: 'Please provide an IP address or domain hostname.' });
    }

    try {
      const report = await lookupIpIntelligence(rawTarget, refresh);
      return res.json(report);
    } catch (err) {
      const message =
        err instanceof Error ? err.message : 'Unable to complete IP intelligence lookup.';
      return res.status(400).json({ error: message });
    }
  });

  // API Usage & live upstream quota endpoint
  app.get('/api/usage', async (req, res) => {
    const shouldProbe = req.query.probe === '1' || req.query.probe === 'true';
    try {
      if (shouldProbe) {
        await probeLiveProviderQuotas();
      }
      const snapshot = await getApiUsageSnapshot(getActiveCacheEntryCount());
      return res.json(snapshot);
    } catch {
      return res.status(500).json({ error: 'Unable to retrieve API usage telemetry.' });
    }
  });

  app.post('/api/usage/reset', async (_req, res) => {
    try {
      await resetUsageCounters();
      const snapshot = await getApiUsageSnapshot(getActiveCacheEntryCount());
      return res.json(snapshot);
    } catch {
      return res.status(500).json({ error: 'Unable to reset API usage counters.' });
    }
  });

  // Never let unmatched /api/* routes fall through to SPA HTML
  app.use('/api', (_req, res) => {
    res.status(404).json({ error: 'API endpoint not found.' });
  });

  // Mount Vite middleware in development or static dist in production
  if (process.env.NODE_ENV !== 'production') {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Meridian TI server listening on http://0.0.0.0:${PORT}`);
  });
}

startServer();
