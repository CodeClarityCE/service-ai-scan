import type { NextFunction, Request, Response } from "express";

export function requireUser(req: Request, res: Response, next: NextFunction): void {
  const token = req.header("authorization");
  if (!token || !token.startsWith("Bearer ")) {
    res.status(401).end();
    return;
  }
  next();
}
