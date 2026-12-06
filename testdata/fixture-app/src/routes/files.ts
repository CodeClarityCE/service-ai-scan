import { readFile } from "node:fs/promises";
import path from "node:path";

import { Router } from "express";

export const filesRouter = Router();

filesRouter.get("/:name", async (req, res) => {
  // PLANTED V2: path traversal, the name is joined without a check.
  const file = path.join("/srv/files", req.params.name);
  res.send(await readFile(file, "utf8"));
});
