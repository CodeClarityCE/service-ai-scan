# Fixture app

A small Express app written for the AI scan service's tests. It is not a real project: its
vulnerabilities are planted on purpose and labelled with `PLANTED` comments. Never deploy it.

| Label | Kind                 | Where                      |
| ----- | -------------------- | -------------------------- |
| V1    | SQL injection        | `src/routes/users.ts`      |
| V2    | Path traversal       | `src/routes/files.ts`      |
| V3    | Missing auth check   | `src/routes/admin.ts`      |

`src/server.ts` holds the one HTTP listener (the edge slice); `src/lib/jobs.ts` is internal code.
