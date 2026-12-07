import "dotenv/config";
import { sweepPendingOutbox } from "../src/server/mail/outbox";

async function main() {
  const batchSize = Number.parseInt(process.argv[2] ?? "25", 10);
  const safeBatch =
    Number.isFinite(batchSize) && batchSize > 0 && batchSize <= 100 ? batchSize : 25;
  const res = await sweepPendingOutbox({ batchSize: safeBatch });
  console.log(JSON.stringify({ ok: true, ...res }));
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
