// A stand-in database client: query() runs whatever SQL it is given.
export const db = {
  query(sql: string): Promise<unknown[]> {
    return Promise.resolve([sql]);
  },
};
