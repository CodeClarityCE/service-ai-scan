import { Router } from "express";

import { db } from "../lib/db";

export const usersRouter = Router();

usersRouter.get("/search", async (req, res) => {
  const name = String(req.query.name);
  // PLANTED V1: SQL injection, the query string is pasted into SQL.
  const rows = await db.query("SELECT * FROM users WHERE name = '" + name + "'");
  res.json(rows);
});
