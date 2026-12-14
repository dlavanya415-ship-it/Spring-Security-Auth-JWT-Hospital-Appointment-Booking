import dotenv from 'dotenv';
import fs from 'node:fs';
import path from 'node:path';
import express from 'express';
import { createHospitalApp } from './server/app.ts';

dotenv.config();

async function startServer() {
  const { app } = createHospitalApp();
  const isProd = process.env.NODE_ENV === 'production';
  const port = Number(process.env.PORT || 3000);
  const bindAddress = process.env.BIND_ADDRESS || (isProd ? '127.0.0.1' : '0.0.0.0');

  if (!isProd) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    if (fs.existsSync(distDir)) {
      app.use(express.static(distDir));
      app.get('/{*splat}', (_req, res) => {
        res.sendFile(path.join(distDir, 'index.html'));
      });
    }
  }

  app.listen(port, bindAddress, () => {
    console.log(`MedSecure Hospital API listening on http://${bindAddress}:${port}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start MedSecure Hospital API:', err);
  process.exit(1);
});
