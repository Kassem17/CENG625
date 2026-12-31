import { Router } from 'express';
import multer from 'multer';
import fs from 'node:fs';
import os from 'node:os';
import { deleteFile, downloadCiphertext, getFile, listFiles, revokeRecipient, uploadFile } from '../controllers/fileController.js';
import { requireAuth } from '../middleware/auth.js';
const router = Router();
const max = Number(process.env.MAX_FILE_SIZE_MB || 50) * 1024 * 1024;
const upload = multer({ dest: os.tmpdir(), limits: { fileSize: max + 16, files: 1, fields: 1, fieldSize: 256 * 1024 } });
// Remove the multer temp file after every response, including rejected uploads.
function cleanupUpload(req, res, next) {
  res.on('close', () => { if (req.file) fs.promises.rm(req.file.path, { force: true }).catch(() => {}); });
  next();
}
router.use(requireAuth);
router.post('/', upload.single('ciphertext'), cleanupUpload, uploadFile);
router.get('/', listFiles);
router.get('/:id', getFile);
router.get('/:id/ciphertext', downloadCiphertext);
router.post('/:id/revoke', revokeRecipient);
router.delete('/:id', deleteFile);
export default router;
