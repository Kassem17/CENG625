import mongoose from 'mongoose';

const fileSchema = new mongoose.Schema({
  owner: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true, index: true },
  originalName: { type: String, required: true, maxlength: 255 },
  mimeType: { type: String, default: 'application/octet-stream', maxlength: 150 },
  size: { type: Number, required: true },
  storageName: { type: String, required: true, unique: true },
  iv: { type: String, required: true },
  ciphertextSha256: { type: String, required: true },
  manifest: { type: Object, required: true },
  signature: { type: String, required: true },
  wrappedKeys: [{
    recipient: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
    wrappedKey: { type: String, required: true }
  }],
  revokedRecipients: [{ type: mongoose.Schema.Types.ObjectId, ref: 'User' }],
  deletedAt: { type: Date, default: null }
}, { timestamps: true });

// Database-level guard so two simultaneous replays cannot both be stored.
fileSchema.index({ 'manifest.packageId': 1 }, { unique: true, sparse: true });

export default mongoose.model('File', fileSchema);
