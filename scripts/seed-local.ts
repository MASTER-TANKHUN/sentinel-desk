import dotenv from "dotenv";

dotenv.config({ path: ".env.local" });
dotenv.config();

async function main() {
  const { seedLocalPentestData } = await import("../src/server/internal/seed-local");
  const result = await seedLocalPentestData();
  if (result.alreadySeeded) {
    console.log(
      JSON.stringify(
        {
          ok: true,
          alreadySeeded: true,
          message:
            "Seed accounts already exist in the local Firestore Emulator. Restart the emulator to re-seed fresh TOTP/PAT secrets.",
        },
        null,
        2,
      ),
    );
    return;
  }

  console.log(
    JSON.stringify(
      {
        ok: true,
        alreadySeeded: false,
        accounts: {
          admin: {
            uid: result.accounts.admin.uid,
            workspaceId: result.accounts.admin.workspaceId,
            email: result.accounts.admin.email,
            password: result.accounts.admin.password,
            role: result.accounts.admin.role,
            totpSecretBase32: result.accounts.admin.totpSecretBase32,
            backupCode: result.accounts.admin.backupCodes[0] ?? "",
          },
          alice: {
            uid: result.accounts.alice.uid,
            workspaceId: result.accounts.alice.workspaceId,
            email: result.accounts.alice.email,
            password: result.accounts.alice.password,
            role: result.accounts.alice.role,
            totpSecretBase32: result.accounts.alice.totpSecretBase32,
            backupCode: result.accounts.alice.backupCodes[0] ?? "",
          },
          bob: {
            uid: result.accounts.bob.uid,
            workspaceId: result.accounts.bob.workspaceId,
            email: result.accounts.bob.email,
            password: result.accounts.bob.password,
            role: result.accounts.bob.role,
            totpSecretBase32: result.accounts.bob.totpSecretBase32,
            backupCode: result.accounts.bob.backupCodes[0] ?? "",
          },
        },
        alicePatToken: result.alicePatToken,
        aliceEvidenceFindingId: result.aliceEvidenceFindingId,
        bobFindingId: result.bobFindingId,
        checkpointId: result.checkpointId,
        counts: result.counts,
      },
      null,
      2,
    ),
  );
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : err);
  process.exit(1);
});
