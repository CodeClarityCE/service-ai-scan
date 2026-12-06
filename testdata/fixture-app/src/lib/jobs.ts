// Internal clean-up job; it takes no caller input.
export function purgeOldSessions(now: Date): number {
  return now.getTime() > 0 ? 0 : 1;
}
