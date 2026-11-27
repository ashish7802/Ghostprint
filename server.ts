import 'dotenv/config';
import express from 'express';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createServer as createViteServer } from 'vite';
import { createApiApp } from './server/app';
import { GhostPrintDatabase } from './server/db';
import { ServerEd25519Signer } from './server/signer';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

async function startServer() {
  const port = Number(process.env.PORT) || 3000;
  const db = new GhostPrintDatabase(process.env.SQLITE_DB_PATH || './data/ghostprint.db');
  db.bootstrapOfflineArchiveIfEmpty();

  const signer = new ServerEd25519Signer();
  const app = createApiApp(db, signer);

  if (process.env.NODE_ENV === 'production') {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  } else {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  }

  app.listen(port, '0.0.0.0', () => {
    console.log(
      `[GhostPrint v2] Full-stack forensic server running at http://0.0.0.0:${port} (SQLite append-only ledger + Ed25519 signer)`
    );
  });
}

startServer().catch((err) => {
  console.error('[GhostPrint v2] Fatal server startup error:', err);
  process.exit(1);
});
