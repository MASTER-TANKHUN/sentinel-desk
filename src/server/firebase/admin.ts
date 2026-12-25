import "server-only";
import {
  type App,
  cert,
  deleteApp,
  getApps,
  initializeApp,
  type ServiceAccount,
} from "firebase-admin/app";
import { type Firestore, getFirestore, Timestamp } from "firebase-admin/firestore";
import { getServerEnv, parseGcpServiceAccount } from "@/env";

const APP_NAME = "sentineldesk-admin";

interface GlobalAdminState {
  app: App | null;
  db: Firestore | null;
}

const globalForAdmin = globalThis as unknown as {
  __sentinelDeskAdmin?: GlobalAdminState;
};

function getGlobalState(): GlobalAdminState {
  if (!globalForAdmin.__sentinelDeskAdmin) {
    globalForAdmin.__sentinelDeskAdmin = { app: null, db: null };
  }
  return globalForAdmin.__sentinelDeskAdmin;
}

export function getAdminApp(): App {
  const state = getGlobalState();
  if (state.app) {
    return state.app;
  }

  const existing = getApps().find((app) => app.name === APP_NAME);
  if (existing) {
    state.app = existing;
    return state.app;
  }

  const env = getServerEnv();

  if (env.FIRESTORE_EMULATOR_HOST) {
    process.env.FIRESTORE_EMULATOR_HOST = env.FIRESTORE_EMULATOR_HOST;
    state.app = initializeApp({ projectId: env.FIREBASE_PROJECT_ID }, APP_NAME);
    return state.app;
  }

  const serviceAccount = parseGcpServiceAccount(env.GCP_SERVICE_ACCOUNT_JSON);
  if (serviceAccount) {
    state.app = initializeApp(
      {
        projectId: env.FIREBASE_PROJECT_ID,
        credential: cert({
          ...serviceAccount,
          project_id: serviceAccount.project_id ?? env.FIREBASE_PROJECT_ID,
        } as ServiceAccount),
      },
      APP_NAME,
    );
    return state.app;
  }

  // Ambient credentials (GCP runtimes, or GOOGLE_APPLICATION_CREDENTIALS for workload identity)
  state.app = initializeApp({ projectId: env.FIREBASE_PROJECT_ID }, APP_NAME);
  return state.app;
}

export function getAdminDb(): Firestore {
  const state = getGlobalState();
  if (state.db) {
    return state.db;
  }
  const db = getFirestore(getAdminApp());
  try {
    db.settings({ ignoreUndefinedProperties: true });
  } catch {
    // Firestore instance already configured in another bundle context
  }
  state.db = db;
  return state.db;
}

export function ttlAtFromMs(epochMs: number): Timestamp {
  return Timestamp.fromMillis(epochMs);
}

export async function resetAdminDbForTests(): Promise<void> {
  const state = getGlobalState();
  if (state.app) {
    await deleteApp(state.app);
  }
  state.app = null;
  state.db = null;
}
