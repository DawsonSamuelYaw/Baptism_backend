import 'dotenv/config';
import path from 'node:path';
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import express from 'express';
import mongoose from 'mongoose';
import helmet from 'helmet';
import cookieParser from 'cookie-parser';
import rateLimit from 'express-rate-limit';
import authRoutes from './auth.js';
import apiRoutes from './routes.js';

const { MONGODB_URI, JWT_SECRET, SETUP_CODE, PORT = 5000 } = process.env;
if (!MONGODB_URI || !JWT_SECRET || JWT_SECRET.length < 32 || !SETUP_CODE) {
  console.error('Set MONGODB_URI, JWT_SECRET (32+ characters) and SETUP_CODE in server/.env');
  process.exit(1);
}

const app = express();
if (process.env.TRUST_PROXY) app.set('trust proxy', 1);

app.use(
  helmet({
    contentSecurityPolicy: {
      directives: {
        'upgrade-insecure-requests': process.env.NODE_ENV === 'production' ? [] : null,
      },
    },
  })
);
app.use(express.json({ limit: '20kb' }));
app.use(cookieParser());

app.use('/api', rateLimit({ windowMs: 60 * 1000, limit: 300 }), (req, res, next) => {
  res.set('Cache-Control', 'no-store'); // personal data should not be cached
  // extra CSRF protection: other websites cannot send this header
  if (req.method !== 'GET' && req.get('X-Requested-With') !== 'fetch') {
    return res.status(403).json({ message: 'Request blocked.' });
  }
  req.body = req.body || {};
  next();
});

app.use('/api/auth', authRoutes);
app.use('/api', apiRoutes);
app.use('/api', (req, res) => res.status(404).json({ message: 'Not found.' }));

// in production the same server also serves the React app
const dist = path.join(path.dirname(fileURLToPath(import.meta.url)), '../../client/dist');
if (fs.existsSync(dist)) {
  app.use(express.static(dist));
  app.use((req, res) => res.sendFile(path.join(dist, 'index.html')));
}

app.use((err, req, res, next) => {
  console.error(err);
  res.status(err.status || 500).json({ message: 'Something went wrong. Please try again.' });
});

mongoose
  .connect(MONGODB_URI)
  .then(() => app.listen(PORT, () => console.log(`Server running on http://localhost:${PORT}`)))
  .catch((err) => {
    console.error('Could not connect to MongoDB:', err.message);
    process.exit(1);
  });
