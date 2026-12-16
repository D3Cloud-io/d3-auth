import { PrismaPg } from '@prisma/adapter-pg';
import pg from 'pg';
import { PrismaClient } from './generated/prisma/client.js';

export type Db = PrismaClient;

/** How long $disconnect waits for the server to close a connection before giving up on it. */
const CLOSE_WAIT_MS = 5_000;

export function createDb(databaseUrl: string): Db {
  // The pool is ours rather than the adapter's so that $disconnect can wait for its connections to
  // actually close. pg's Pool.end() resolves as soon as it has asked each idle client to end — the
  // Terminate message may still be in flight, and the server backend still alive, when it returns.
  // A caller that disconnects and then drops or inspects the database (the restore drill,
  // AUTH-T-6.8) would otherwise race its own connections.
  const pool = new pg.Pool({ connectionString: databaseUrl });
  const open = new Set<Promise<void>>();
  pool.on('connect', (client) => {
    // A client emits 'end' once its socket has closed, which the server does only after the backend
    // has exited.
    const closed = new Promise<void>((resolve) => client.once('end', () => { resolve(); }));
    open.add(closed);
    void closed.then(() => open.delete(closed));
  });

  const db = new PrismaClient({ adapter: new PrismaPg(pool, { disposeExternalPool: true }) });
  const disconnect = db.$disconnect.bind(db);
  db.$disconnect = async () => {
    await disconnect();
    if (open.size === 0) return;
    let timer: NodeJS.Timeout | undefined;
    await Promise.race([
      Promise.all(open),
      new Promise<void>((resolve) => { timer = setTimeout(resolve, CLOSE_WAIT_MS).unref(); }),
    ]);
    clearTimeout(timer);
  };
  return db;
}
