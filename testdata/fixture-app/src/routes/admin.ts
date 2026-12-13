import { Router } from "express";

import { db } from "../lib/db";

export const adminRouter = Router();

// PLANTED V3: missing auth check, the admin router is mounted without requireUser.
adminRouter.post("/reset", async (_req, res) => {
  await db.query("DELETE FROM users");
  res.status(204).end();
});
