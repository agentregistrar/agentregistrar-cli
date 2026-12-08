import fs from "node:fs";
import { fileURLToPath } from "node:url";
import { AuditShipper } from "./audit-shipper.js";
import { loadConfig, type SidecarConfig } from "./config.js";
import { startGrpcServer, type RunningGrpcServer } from "./grpc-server.js";
import { startHttpServer, type RunningHttpServer } from "./http-server.js";
import { JwksVerifier, SnapshotSyncManager } from "./snapshot-sync.js";

export * from "./audit-shipper.js";
export * from "./config.js";
export * from "./contracts.js";
export {
  ACCESS_RANK,
  buildExtAuthzHeaders,
  classifySnapshotTool,
  evaluateExtAuthzSignals,
  evaluatePolicy,
  maxAccessMode,
  minAccessMode,
  parseModeAAgentPath,
  toEvaluateResponse,
  toExtAuthzMetadata,
  type EvaluatePolicyInput,
  type EvaluatePolicyResult,
  type ExtAuthzRequestSignals,
  type ExtAuthzTokenVerifier,
  type ParsedModeAPath,
  type VerifiedAgentTokenSignal,
  type VerifiedModeDSignal,
  type VerifiedStepupTokenSignal,
} from "@agentregistrar/broker-core/pdp/evaluate";
export * from "./grpc-server.js";
export * from "./http-server.js";
export * from "./invalidate.js";
export * from "./snapshot-sync.js";

export interface SidecarRuntime {
  config: SidecarConfig;
  jwksVerifier: JwksVerifier;
  snapshotSync: SnapshotSyncManager;
  auditShipper: AuditShipper;
  httpServer: RunningHttpServer;
  grpcServer: RunningGrpcServer | null;
  shutdown: () => Promise<void>;
}

/** Boots the policy-sync sidecar (HTTP PDP, optional Envoy v3 gRPC PDP, snapshot poller, and audit shipper). */
export async function startSidecar(
  env: NodeJS.ProcessEnv = process.env,
): Promise<SidecarRuntime> {
  const config = loadConfig(env);
  const jwksVerifier = new JwksVerifier(config);
  const snapshotSync = new SnapshotSyncManager(config, jwksVerifier);
  const auditShipper = new AuditShipper(config);

  // Start servers before initial sync so /healthz and authz endpoints actively fail closed (503 / UNAVAILABLE).
  const httpServer = await startHttpServer({
    config,
    jwksVerifier,
    snapshotSync,
    auditShipper,
  });

  let grpcServer: RunningGrpcServer | null = null;
  if (config.grpcEnabled) {
    try {
      grpcServer = await startGrpcServer({
        config,
        jwksVerifier,
        snapshotSync,
        auditShipper,
      });
    } catch (error) {
      await httpServer.close();
      throw error;
    }
  }

  auditShipper.start();
  await snapshotSync.start();

  let shuttingDown = false;
  const shutdown = async (): Promise<void> => {
    if (shuttingDown) {
      return;
    }
    shuttingDown = true;
    console.log(
      JSON.stringify({
        scope: "sidecar.runtime",
        event: "shutting_down",
      }),
    );

    snapshotSync.stop();
    await Promise.allSettled([
      httpServer.close(),
      grpcServer ? grpcServer.close() : Promise.resolve(),
    ]);
    await auditShipper.stop();
  };

  return {
    config,
    jwksVerifier,
    snapshotSync,
    auditShipper,
    httpServer,
    grpcServer,
    shutdown,
  };
}

function isMainEntrypoint(): boolean {
  const entry = process.argv[1];
  if (!entry) {
    return false;
  }
  try {
    return (
      fs.realpathSync(entry) ===
      fs.realpathSync(fileURLToPath(import.meta.url))
    );
  } catch {
    return false;
  }
}

if (isMainEntrypoint()) {
  startSidecar()
    .then((runtime) => {
      const handleSignal = (signal: NodeJS.Signals) => {
        console.log(
          JSON.stringify({
            scope: "sidecar.runtime",
            event: "signal_received",
            signal,
          }),
        );
        void runtime
          .shutdown()
          .then(() => process.exit(0))
          .catch((err) => {
            console.error(
              JSON.stringify({
                scope: "sidecar.runtime",
                event: "shutdown_error",
                error: err instanceof Error ? err.message : "unknown_error",
              }),
            );
            process.exit(1);
          });
      };

      process.on("SIGTERM", handleSignal);
      process.on("SIGINT", handleSignal);
    })
    .catch((err) => {
      console.error(
        JSON.stringify({
          scope: "sidecar.runtime",
          event: "startup_failed",
          error: err instanceof Error ? err.message : "unknown_error",
        }),
      );
      process.exit(1);
    });
}
