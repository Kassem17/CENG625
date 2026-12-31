import { Router } from 'express';
import rateLimit from 'express-rate-limit';
import { changePassword, login, me, register } from '../controllers/authController.js';
import { requireAuth } from '../middleware/auth.js';

const limiter = extra => rateLimit({
  windowMs: 15 * 60 * 1000, limit: 20, standardHeaders: 'draft-7', legacyHeaders: false,
  message: { message: 'Too many attempts. Try again later.' }, ...extra
});
const router = Router();
router.post('/register', limiter(), register);
router.post('/login', limiter({ skipSuccessfulRequests: true }), login);   // only failures count
router.post('/password', limiter({ skipSuccessfulRequests: true }), requireAuth, changePassword);
router.get('/me', requireAuth, me);
export default router;
