import { Router } from 'express';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import rateLimit from 'express-rate-limit';
import { User } from './models.js';

const COOKIE = 'session';
const HOURS = 8;

const cookieOptions = () => ({
  httpOnly: true, // javascript on the page cannot read it
  sameSite: 'strict',
  secure: process.env.COOKIE_SECURE
    ? process.env.COOKIE_SECURE === 'true'
    : process.env.NODE_ENV === 'production',
  path: '/',
});

function startSession(res, user) {
  const token = jwt.sign({ id: user.id, v: user.tokenVersion }, process.env.JWT_SECRET, {
    expiresIn: `${HOURS}h`,
    algorithm: 'HS256',
  });
  res.cookie(COOKIE, token, { ...cookieOptions(), maxAge: HOURS * 60 * 60 * 1000 });
}

// the user is loaded from the database every time, so role changes apply immediately
export async function requireAuth(req, res, next) {
  try {
    const data = jwt.verify(req.cookies[COOKIE], process.env.JWT_SECRET, { algorithms: ['HS256'] });
    const user = await User.findById(data.id);
    if (!user || !user.approved || user.tokenVersion !== data.v) throw new Error('invalid');
    req.user = user;
    next();
  } catch {
    res.status(401).json({ message: 'Please sign in again.' });
  }
}

export function requireAdmin(req, res, next) {
  if (req.user.role !== 'admin') return res.status(403).json({ message: 'Admins only.' });
  next();
}

const strongPassword = (p) => p.length >= 10 && p.length <= 72 && /[a-z]/i.test(p) && /\d/.test(p);
const PASSWORD_RULE = 'Password must be at least 10 characters with letters and numbers.';

const limiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 20,
  skipSuccessfulRequests: true,
  message: { message: 'Too many attempts. Please wait 15 minutes.' },
});

const router = Router();

router.post('/signup', limiter, async (req, res) => {
  const email = String(req.body.email || '').trim().toLowerCase();
  const full_name = String(req.body.full_name || '').trim().slice(0, 100);
  const password = String(req.body.password || '');

  if (!full_name || !/^\S+@\S+\.\S+$/.test(email)) {
    return res.status(400).json({ message: 'Enter your name and a valid email.' });
  }
  if (!strongPassword(password)) return res.status(400).json({ message: PASSWORD_RULE });

  // the very first account becomes admin, and needs the setup code from .env
  const isFirst = (await User.countDocuments()) === 0;
  if (isFirst && req.body.setup_code !== process.env.SETUP_CODE) {
    return res.status(403).json({ message: 'Enter the correct setup code to create the first admin.' });
  }
  if (await User.exists({ email })) {
    return res.status(409).json({ message: 'An account with this email already exists.' });
  }

  const user = await User.create({
    email,
    full_name,
    password: await bcrypt.hash(password, 12),
    role: isFirst ? 'admin' : 'recorder',
    approved: isFirst,
  });

  if (!isFirst) return res.status(201).json({ pending: true });
  startSession(res, user);
  res.status(201).json({ user });
});

router.post('/login', limiter, async (req, res) => {
  const email = String(req.body.email || '').trim().toLowerCase();
  const password = String(req.body.password || '');
  const fail = () => res.status(401).json({ message: 'Incorrect email or password.' });

  const user = await User.findOne({ email });
  if (!user) return fail();
  if (user.lockedUntil > new Date()) {
    return res.status(423).json({ message: 'Account locked. Try again in 15 minutes.' });
  }

  if (!(await bcrypt.compare(password, user.password))) {
    user.failedLogins += 1;
    if (user.failedLogins >= 5) {
      user.lockedUntil = new Date(Date.now() + 15 * 60 * 1000);
      user.failedLogins = 0;
    }
    await user.save();
    return fail();
  }

  if (!user.approved) {
    return res.status(403).json({ message: 'Your account is waiting for admin approval.' });
  }
  user.failedLogins = 0;
  user.lockedUntil = undefined;
  await user.save();
  startSession(res, user);
  res.json({ user });
});

router.post('/logout', (req, res) => {
  res.clearCookie(COOKIE, cookieOptions());
  res.json({ ok: true });
});

router.get('/me', requireAuth, (req, res) => res.json({ user: req.user }));

router.post('/password', requireAuth, limiter, async (req, res) => {
  const current = String(req.body.current || '');
  const next = String(req.body.next || '');
  if (!(await bcrypt.compare(current, req.user.password))) {
    return res.status(400).json({ message: 'Your current password is wrong.' });
  }
  if (!strongPassword(next)) return res.status(400).json({ message: PASSWORD_RULE });
  req.user.password = await bcrypt.hash(next, 12);
  req.user.tokenVersion += 1; // signs out every other device
  await req.user.save();
  startSession(res, req.user);
  res.json({ ok: true });
});

export default router;
