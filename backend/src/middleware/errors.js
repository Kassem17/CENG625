import fs from 'node:fs';
export function notFound(req, res) {
  res.status(404).json({ message: 'Route not found' });
}
export function errorHandler(err, req, res, next) {
  if (req.file?.path) fs.promises.rm(req.file.path, { force: true }).catch(() => {});
  if (err?.code === 'LIMIT_FILE_SIZE') return res.status(413).json({ message: 'File is larger than the server limit' });
  if (err?.name === 'MulterError') return res.status(400).json({ message: err.message });
  if (err?.name === 'ValidationError') return res.status(400).json({ message: 'Invalid data' });
  if (err?.code === 11000) return res.status(409).json({ message: 'Duplicate record rejected' });
  if (['ZodError', 'CastError', 'SyntaxError'].includes(err?.name)) {
    return res.status(400).json({ message: 'Invalid request data' });
  }
  console.error(err);
  res.status(err.status || 500).json({ message: err.status ? err.message : 'Internal server error' });
}
