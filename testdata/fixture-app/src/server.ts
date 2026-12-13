import express from "express";

import { requireUser } from "./lib/auth";
import { adminRouter } from "./routes/admin";
import { filesRouter } from "./routes/files";
import { usersRouter } from "./routes/users";

const app = express();
app.use(express.json());

app.use("/users", requireUser, usersRouter);
app.use("/files", requireUser, filesRouter);
app.use("/admin", adminRouter);

app.listen(8080, () => {
  console.log("listening on 8080");
});
