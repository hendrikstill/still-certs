# One SQL dialect for SQLite and the PostgreSQL family, serializable with retries

still-certs runs on SQLite for evaluation and on PostgreSQL or CockroachDB in production (`databaseURL`). The spec asked for one repository interface with a SQLite and a PostgreSQL implementation. Instead, every package keeps writing plain SQL against `*sql.DB`, in the subset both dialects understand, with `?` placeholders that a thin pgx driver wrapper rewrites to `$n`. We chose this because a repository interface would have doubled several hundred queries, and the copies would drift. The few dialect differences are written portably instead: `ON CONFLICT DO NOTHING` instead of `INSERT OR IGNORE`, `LOWER(x) LIKE` because only SQLite's `LIKE` ignores case, integers instead of booleans, and no JSON functions.

On the PostgreSQL family every transaction is `SERIALIZABLE`, and `store.InTx` runs it again, up to ten times, when the database aborts it for a conflict (SQLSTATE 40001 or 40P01). Several nodes can then share the database as if they ran one after another. The audit log's hash chain depends on this, because each event reads the previous hash before it inserts the next one, and so does the notifier's event cursor. CockroachDB is serializable anyway and aborts such conflicts often, so the retries are needed and not a corner case. Sending a delivery happens outside any transaction; a node first claims the delivery with a conditional `UPDATE`, so two nodes never send the same mail.

## Consequences

- There are two migration lists, SQLite and PostgreSQL. A change to one needs the same change to the other; `TestSchemasMatch` fails when their tables or columns differ. PostgreSQL migration steps must be safe to run twice: nodes starting together run them concurrently, and a node whose DDL collides with another's runs the remaining steps again.
- Transaction bodies may run more than once, so they must only change the database, or local state they reset on each run.
- The whole suite runs against SQLite, PostgreSQL and CockroachDB (`tools/dbtest/run.sh`, and in CI).
- Other databases, such as MySQL, would need their own placeholder and dialect handling and are not planned.
