import { Router } from 'express';
import { searchUsers } from '../controllers/userController.js';
import { requireAuth } from '../middleware/auth.js';
const router = Router();
router.use(requireAuth);
router.get('/search', searchUsers);
export default router;
