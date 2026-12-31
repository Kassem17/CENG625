import User from "../models/User.js";
import { asyncHandler } from "../utils/asyncHandler.js";

const escapeRegex = (text) => text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

// Search by name (start of any word, 2+ characters) or by exact email. Emails are never
// matched partially, and at most 10 users are returned.
export const searchUsers = asyncHandler(async (req, res) => {
  const q = String(req.query.q || "")
    .trim()
    .slice(0, 80);
  if (q.length < 2) return res.json({ users: [] });
  const match = q.includes("@")
    ? { email: q.toLowerCase() }
    : { name: { $regex: `(^|\\s)${escapeRegex(q)}`, $options: "i" } };
  const users = await User.find({ _id: { $ne: req.userId }, ...match })
    .select("name email encryptionPublicKey signingPublicKey")
    .limit(10);
  res.json({ users });
});
