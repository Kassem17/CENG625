import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import mongoose from 'mongoose';
import { z } from 'zod';
import File from '../models/File.js';
import User from '../models/User.js';
import { asyncHandler } from '../utils/asyncHandler.js';
import {
  accessRole, manifestMatchesUpload, sha256Hex, verifyManifestSignature, wrappedKeysMatchManifest
} from '../utils/packageChecks.js';

const uploadSchema = z.object({
  originalName: z.string().min(1).max(255),
  mimeType: z.string().max(150).optional(),
  size: z.number().int().nonnegative(),
  iv: z.string().min(8),
  ciphertextSha256: z.string().regex(/^[a-f0-9]{64}$/i),
  manifest: z.object({
    version: z.number().int(),
    senderId: z.string().min(1),
    packageId: z.string().uuid(),
    originalName: z.string(),
    mimeType: z.string(),
    size: z.number(),
    iv: z.string(),
    ciphertextSha256: z.string(),
    recipientKeyDigests: z.array(z.object({
      recipientId: z.string().min(1),
      wrappedKeySha256: z.string().regex(/^[a-f0-9]{64}$/i)
    })).min(1).max(50),
    createdAt: z.string()
  }),
  signature: z.string().min(20),
  wrappedKeys: z.array(z.object({
    recipientId: z.string().min(1),
    wrappedKey: z.string().min(20)
  })).min(1).max(50)
});

const backendRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../');
const storageDir = () => {
  const configured = process.env.STORAGE_DIR || 'storage';
  return path.isAbsolute(configured) ? configured : path.resolve(backendRoot, configured);
};

export const uploadFile = asyncHandler(async (req, res) => {
  if (!req.file) return res.status(400).json({ message: 'Encrypted file payload is required' });
  const data = uploadSchema.parse(JSON.parse(req.body.metadata || '{}'));
  if (req.file.size !== data.size + 16) return res.status(400).json({ message: 'Ciphertext size must equal plaintext size plus the 16-byte AES-GCM tag' });
  if (!manifestMatchesUpload(data, req.userId)) {
    return res.status(400).json({ message: 'Upload metadata does not match the signed manifest' });
  }

  const quota = Number(process.env.STORAGE_QUOTA_MB || 500) * 1024 * 1024;
  const [usage] = await File.aggregate([
    // aggregate() does not cast types, so the owner id is converted explicitly.
    { $match: { owner: new mongoose.Types.ObjectId(String(req.userId)), deletedAt: null } },
    { $group: { _id: null, total: { $sum: '$size' } } }
  ]);
  if ((usage?.total || 0) + data.size > quota) {
    return res.status(413).json({ message: 'Storage quota exceeded. Delete old files first.' });
  }

  if (await File.exists({ 'manifest.packageId': data.manifest.packageId })) {
    return res.status(409).json({ message: 'Replay detected: this signed package was already uploaded' });
  }

  const recipientIds = data.wrappedKeys.map(x => x.recipientId);
  if (new Set(recipientIds).size !== recipientIds.length || recipientIds.includes(String(req.userId))) {
    return res.status(400).json({ message: 'Recipients must be unique and cannot include the sender' });
  }
  const recipients = await User.find({ _id: { $in: recipientIds } }).select('_id');
  if (recipients.length !== recipientIds.length) return res.status(400).json({ message: 'One or more recipients do not exist' });

  if (!wrappedKeysMatchManifest(data.wrappedKeys, data.manifest.recipientKeyDigests)) {
    return res.status(400).json({ message: 'Recipient key wrappers do not match the signed manifest' });
  }

  const sender = await User.findById(req.userId).select('signingPublicKey');
  if (!sender) return res.status(401).json({ message: 'Sender account no longer exists' });
  const signatureValid = verifyManifestSignature(data.manifest, data.signature, sender.signingPublicKey);
  if (!signatureValid) return res.status(400).json({ message: 'Digital signature is invalid; upload rejected' });

  const uploadedBytes = await fs.promises.readFile(req.file.path);
  const actualDigest = sha256Hex(uploadedBytes);
  if (actualDigest !== data.ciphertextSha256) return res.status(400).json({ message: 'Ciphertext digest mismatch; upload rejected' });

  const storageName = `${crypto.randomUUID()}.bin`;
  const target = path.join(storageDir(), storageName);
  await fs.promises.mkdir(storageDir(), { recursive: true });
  await fs.promises.copyFile(req.file.path, target);

  try {
    const record = await File.create({
      owner: req.userId,
      originalName: data.originalName,
      mimeType: data.mimeType || 'application/octet-stream',
      size: data.size,
      storageName,
      iv: data.iv,
      ciphertextSha256: data.ciphertextSha256,
      manifest: data.manifest,
      signature: data.signature,
      wrappedKeys: data.wrappedKeys.map(x => ({ recipient: x.recipientId, wrappedKey: x.wrappedKey }))
    });
    res.status(201).json({ file: { id: record._id, originalName: record.originalName, createdAt: record.createdAt } });
  } catch (error) {
    await fs.promises.rm(target, { force: true });
    throw error;
  }
});

function summary(file, userId) {
  return {
    id: file._id, originalName: file.originalName, mimeType: file.mimeType,
    size: file.size, createdAt: file.createdAt, owner: file.owner, recipientId: userId,
    manifest: file.manifest, signature: file.signature,
    ciphertextSha256: file.ciphertextSha256, iv: file.iv,
    wrappedKey: file.wrappedKeys.find(x => String(x.recipient?._id ?? x.recipient) === userId)?.wrappedKey
  };
}

const recipientList = file => file.wrappedKeys.filter(x => x.recipient).map(x => ({
  id: String(x.recipient._id), name: x.recipient.name, email: x.recipient.email,
  revoked: file.revokedRecipients.some(r => String(r) === String(x.recipient._id))
}));

export const listFiles = asyncHandler(async (req, res) => {
  const userId = String(req.userId);
  const [sent, received] = await Promise.all([
    File.find({ owner: req.userId, deletedAt: null })
      .populate('owner', 'name email').populate('wrappedKeys.recipient', 'name email').sort({ createdAt: -1 }),
    File.find({ 'wrappedKeys.recipient': req.userId, revokedRecipients: { $ne: req.userId }, deletedAt: null })
      .populate('owner', 'name email').sort({ createdAt: -1 })
  ]);
  res.json({
    sent: sent.map(f => ({ ...summary(f, userId), recipients: recipientList(f) })),
    received: received.map(f => summary(f, userId))
  });
});

export const getFile = asyncHandler(async (req, res) => {
  const file = await File.findById(req.params.id).populate('owner', 'name email signingPublicKey');
  if (!file || file.deletedAt) return res.status(404).json({ message: 'File not found' });
  const role = accessRole(file, req.userId);
  if (!role) return res.status(403).json({ message: 'You are not authorized to access this file' });
  const data = summary(file, String(req.userId));
  res.json({
    file: {
      ...data, wrappedKey: role === 'owner' ? null : data.wrappedKey,
      owner: { id: file.owner._id, name: file.owner.name, email: file.owner.email, signingPublicKey: file.owner.signingPublicKey }
    }
  });
});

export const downloadCiphertext = asyncHandler(async (req, res) => {
  const file = await File.findById(req.params.id);
  if (!file || file.deletedAt) return res.status(404).json({ message: 'File not found' });
  if (!accessRole(file, req.userId)) return res.status(403).json({ message: 'Access denied' });
  res.type('application/octet-stream').sendFile(path.join(storageDir(), file.storageName));
});

export const revokeRecipient = asyncHandler(async (req, res) => {
  const { recipientId } = z.object({ recipientId: z.string().min(1) }).parse(req.body);
  const file = await File.findOne({ _id: req.params.id, owner: req.userId, deletedAt: null });
  if (!file) return res.status(404).json({ message: 'File not found' });
  if (!file.wrappedKeys.some(entry => String(entry.recipient) === recipientId)) {
    return res.status(400).json({ message: 'The selected user is not a recipient of this file' });
  }
  await File.updateOne({ _id: file._id }, { $addToSet: { revokedRecipients: recipientId } });
  res.json({ message: 'Recipient access revoked for future server downloads. Previously downloaded copies cannot be recalled.' });
});

// The ciphertext is removed, but the record stays so its packageId can never be replayed.
export const deleteFile = asyncHandler(async (req, res) => {
  const file = await File.findOne({ _id: req.params.id, owner: req.userId, deletedAt: null });
  if (!file) return res.status(404).json({ message: 'File not found' });
  await File.updateOne({ _id: file._id }, { $set: { deletedAt: new Date(), wrappedKeys: [] } });
  await fs.promises.rm(path.join(storageDir(), file.storageName), { force: true });
  res.json({ message: 'File deleted from the server.' });
});
