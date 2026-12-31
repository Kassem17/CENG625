import argon2 from 'argon2';
import jwt from 'jsonwebtoken';
import { z } from 'zod';
import User from '../models/User.js';
import { asyncHandler } from '../utils/asyncHandler.js';
import { isRsa3072PublicKey } from '../utils/packageChecks.js';

// The client never sends the password, only a 256-bit value derived from it (hex).
const loginValue = z.string().regex(/^[a-f0-9]{64}$/);
const publicKey = z.string().max(2000).refine(isRsa3072PublicKey, 'RSA-3072 public key required');
const backupSchema = z.object({
  salt: z.string().min(16).max(64), iv: z.string().min(16).max(32),
  ciphertext: z.string().min(100).max(20000), iterations: z.number().int().min(600000).max(5000000)
});

const registerSchema = z.object({
  name: z.string().trim().min(2).max(80),
  email: z.string().email().max(254),
  password: loginValue,
  encryptionPublicKey: publicKey,
  signingPublicKey: publicKey,
  encryptedPrivateKeyBackup: backupSchema
});

const safeUser = user => ({
  id: user._id,
  name: user.name,
  email: user.email,
  encryptionPublicKey: user.encryptionPublicKey,
  signingPublicKey: user.signingPublicKey,
  encryptedPrivateKeyBackup: user.encryptedPrivateKeyBackup,
  createdAt: user.createdAt
});

function issueToken(user) {
  return jwt.sign({ tv: user.tokenVersion || 0 }, process.env.JWT_SECRET,
    { algorithm: 'HS256', subject: String(user._id), expiresIn: '2h' });
}

export const register = asyncHandler(async (req, res) => {
  const data = registerSchema.parse(req.body);
  const email = data.email.toLowerCase();
  if (await User.exists({ email })) return res.status(409).json({ message: 'Email is already registered' });
  const { password, ...profile } = data;
  const passwordHash = await argon2.hash(password, { type: argon2.argon2id });
  const user = await User.create({ ...profile, email, passwordHash });
  res.status(201).json({ token: issueToken(user), user: safeUser(user) });
});

// Verified for unknown emails too, so response time does not reveal which accounts exist.
let dummyHash;

export const login = asyncHandler(async (req, res) => {
  const schema = z.object({ email: z.string().email(), password: z.string().min(1).max(128) });
  const data = schema.parse(req.body);
  const user = await User.findOne({ email: data.email.toLowerCase() }).select('+passwordHash');
  dummyHash ||= await argon2.hash('no-such-user', { type: argon2.argon2id });
  const valid = await argon2.verify(user?.passwordHash || dummyHash, data.password);
  if (!user || !valid) return res.status(401).json({ message: 'Email or password is incorrect' });
  res.json({ token: issueToken(user), user: safeUser(user) });
});

// Key pairs stay the same; only the encrypted backup and the login hash change.
export const changePassword = asyncHandler(async (req, res) => {
  const data = z.object({
    currentPassword: loginValue, newPassword: loginValue, encryptedPrivateKeyBackup: backupSchema
  }).parse(req.body);
  const user = await User.findById(req.userId).select('+passwordHash');
  if (!user || !(await argon2.verify(user.passwordHash, data.currentPassword))) {
    return res.status(403).json({ message: 'Current password is incorrect' });
  }
  user.passwordHash = await argon2.hash(data.newPassword, { type: argon2.argon2id });
  user.encryptedPrivateKeyBackup = data.encryptedPrivateKeyBackup;
  user.tokenVersion = (user.tokenVersion || 0) + 1;
  await user.save();
  res.json({ token: issueToken(user), user: safeUser(user) });
});

export const me = asyncHandler(async (req, res) => {
  const user = await User.findById(req.userId);
  if (!user) return res.status(404).json({ message: 'User not found' });
  res.json({ user: safeUser(user) });
});
