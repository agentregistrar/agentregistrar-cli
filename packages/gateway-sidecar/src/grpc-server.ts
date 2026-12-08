import path from "node:path";
import { fileURLToPath } from "node:url";
import * as grpc from "@grpc/grpc-js";
import * as protoLoader from "@grpc/proto-loader";
import type { AuditShipper } from "./audit-shipper.js";
import { timingSafeEqualStrings, type SidecarConfig } from "./config.js";
import {
  buildExtAuthzHeaders,
  evaluateExtAuthzSignals,
  toExtAuthzMetadata,
  type EvaluatePolicyResult,
  type ExtAuthzRequestSignals,
} from "@agentregistrar/broker-core/pdp/evaluate";
import type { JwksVerifier, SnapshotSyncManager } from "./snapshot-sync.js";

interface ProtoValue {
  kind?: string;
  nullValue?: string | number;
  numberValue?: number;
  stringValue?: string;
  boolValue?: boolean;
  structValue?: ProtoStruct;
  listValue?: { values?: ProtoValue[] };
  null_value?: string | number;
  number_value?: number;
  string_value?: string;
  bool_value?: boolean;
  struct_value?: ProtoStruct;
  list_value?: { values?: ProtoValue[] };
}

interface ProtoStruct {
  fields?: Record<string, ProtoValue>;
}

interface CheckRequest {
  attributes?: {
    request?: {
      http?: {
        method?: string;
        path?: string;
        headers?: Record<string, string>;
      };
    };
    context_extensions?: Record<string, string>;
    metadata_context?: {
      filter_metadata?: Record<string, ProtoStruct>;
    };
  };
}

/**
 * Decodes a `google.protobuf.Value` (supporting both camelCase and snake_case
 * proto-loader representations).
 */
export function decodeProtoValue(val: ProtoValue | undefined): unknown {
  if (!val) return undefined;
  const stringVal = val.stringValue ?? val.string_value;
  if (
    stringVal !== undefined &&
    (val.kind === undefined ||
      val.kind === "stringValue" ||
      val.kind === "string_value")
  ) {
    return stringVal;
  }
  const numberVal = val.numberValue ?? val.number_value;
  if (
    numberVal !== undefined &&
    (val.kind === undefined ||
      val.kind === "numberValue" ||
      val.kind === "number_value")
  ) {
    return numberVal;
  }
  const boolVal = val.boolValue ?? val.bool_value;
  if (
    boolVal !== undefined &&
    (val.kind === undefined ||
      val.kind === "boolValue" ||
      val.kind === "bool_value")
  ) {
    return boolVal;
  }
  const structVal = val.structValue ?? val.struct_value;
  if (
    structVal !== undefined &&
    (val.kind === undefined ||
      val.kind === "structValue" ||
      val.kind === "struct_value")
  ) {
    return decodeProtoStruct(structVal);
  }
  const listVal = val.listValue ?? val.list_value;
  if (
    listVal !== undefined &&
    (val.kind === undefined ||
      val.kind === "listValue" ||
      val.kind === "list_value")
  ) {
    return (listVal.values ?? []).map((item) => decodeProtoValue(item));
  }
  if (
    val.kind === "nullValue" ||
    val.kind === "null_value" ||
    val.nullValue !== undefined ||
    val.null_value !== undefined
  ) {
    return null;
  }
  return undefined;
}

/** Decodes a `google.protobuf.Struct` into a plain JavaScript record. */
export function decodeProtoStruct(
  struct: ProtoStruct | undefined,
): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  if (!struct?.fields) return out;
  for (const [k, v] of Object.entries(struct.fields)) {
    const decoded = decodeProtoValue(v);
    if (decoded !== undefined) {
      out[k] = decoded;
    }
  }
  return out;
}

/** Encodes a plain JavaScript value into camelCase `google.protobuf.Value`. */
export function encodeProtoValue(val: unknown): ProtoValue {
  if (val === null || val === undefined) {
    return { nullValue: 0 };
  }
  if (typeof val === "string") {
    return { stringValue: val };
  }
  if (typeof val === "number") {
    return { numberValue: val };
  }
  if (typeof val === "boolean") {
    return { boolValue: val };
  }
  if (Array.isArray(val)) {
    return { listValue: { values: val.map((item) => encodeProtoValue(item)) } };
  }
  if (typeof val === "object") {
    return { structValue: encodeProtoStruct(val as Record<string, unknown>) };
  }
  return { stringValue: String(val) };
}

/** Encodes a plain JavaScript object into camelCase `google.protobuf.Struct`. */
export function encodeProtoStruct(obj: Record<string, unknown>): ProtoStruct {
  const fields: Record<string, ProtoValue> = {};
  for (const [k, v] of Object.entries(obj)) {
    if (v !== undefined) {
      fields[k] = encodeProtoValue(v);
    }
  }
  return { fields };
}

function getHeader(
  headers: Record<string, string>,
  name: string,
): string | undefined {
  const target = name.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === target && v !== undefined && v !== "") {
      return v;
    }
  }
  return undefined;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function asString(value: unknown): string | undefined {
  if (typeof value === "string") {
    const trimmed = value.trim();
    return trimmed || undefined;
  }
  if (Array.isArray(value)) {
    const joined = value
      .map((item) => String(item).trim())
      .filter(Boolean)
      .join(" ");
    return joined || undefined;
  }
  return undefined;
}

function parseModeDWagTargetPath(
  requestPath: string | null | undefined,
): string | null {
  if (!requestPath) {
    return null;
  }
  const cleanPath = requestPath.split("?")[0]?.trim() ?? "";
  const match = /^\/wag\/([a-z0-9][a-z0-9_-]{0,63})(?:\/|$)/i.exec(cleanPath);
  return match?.[1]?.toLowerCase() ?? null;
}

function extractGrpcRequestSignals(
  req: CheckRequest | undefined,
  config: SidecarConfig,
): { gatewayKey: string; signals: ExtAuthzRequestSignals } {
  const attrs = req?.attributes;
  const http = attrs?.request?.http;
  const httpHeaders = http?.headers ?? {};
  const filterMetadata = attrs?.metadata_context?.filter_metadata ?? {};
  const contextExtensions = attrs?.context_extensions ?? {};

  const candidateMaps: Array<Record<string, unknown>> = [];

  for (const structVal of Object.values(filterMetadata)) {
    const decoded = decodeProtoStruct(structVal);
    candidateMaps.push(decoded);
    for (const nested of Object.values(decoded)) {
      if (isRecord(nested)) {
        candidateMaps.push(nested);
        if (isRecord(nested.payload)) {
          candidateMaps.push(nested.payload);
        }
        if (isRecord(nested.claims)) {
          candidateMaps.push(nested.claims);
        }
      }
    }
  }

  if (Object.keys(contextExtensions).length > 0) {
    candidateMaps.push(contextExtensions);
  }

  const pickFirst = (keys: string[]): string | undefined => {
    for (const key of keys) {
      for (const map of candidateMaps) {
        const val = asString(map[key]);
        if (val) return val;
      }
    }
    return undefined;
  };

  const callerSub =
    getHeader(httpHeaders, "x-ar-human-sub")?.trim() ??
    pickFirst(["x-ar-human-sub", "human_sub", "sub"]) ??
    "";

  const scopesRaw =
    getHeader(httpHeaders, "x-ar-human-scopes") ??
    pickFirst(["x-ar-human-scopes", "human_scopes", "scope", "scopes"]) ??
    "";
  const callerScopes = scopesRaw.split(/[\s,]+/).filter(Boolean);

  const modeBSet = new Set<string>();
  for (const headerName of [
    "x-ar-act-sub",
    "x-ar-agent-claim",
    "x-ar-jwt-actor",
  ]) {
    const val = getHeader(httpHeaders, headerName)?.trim();
    if (val) modeBSet.add(val);
  }
  const metaActor = pickFirst([
    "x-ar-act-sub",
    "x-ar-agent-claim",
    "x-ar-jwt-actor",
    "jwt_actor",
    "actor",
    "agent_id",
  ]);
  if (metaActor) {
    modeBSet.add(metaActor);
  }
  for (const map of candidateMaps) {
    if (isRecord(map.act)) {
      const sub = asString(map.act.sub);
      if (sub) {
        modeBSet.add(sub);
      }
    }
  }

  const originalPath =
    getHeader(httpHeaders, "x-ar-original-path")?.trim() ??
    getHeader(httpHeaders, "x-ar-request-path")?.trim() ??
    pickFirst(["x-ar-original-path", "x-ar-request-path", "request_path", "path"]) ??
    (http?.path ? http.path.trim() : null);

  const wagPathTarget = parseModeDWagTargetPath(originalPath);
  const targetSlug =
    getHeader(httpHeaders, "x-ar-target-slug")?.trim() ??
    getHeader(httpHeaders, "x-ar-mcp-target")?.trim() ??
    pickFirst(["x-ar-target-slug", "x-ar-mcp-target", "target_slug", "mcp_target", "target"]) ??
    wagPathTarget ??
    config.defaultMcpTarget;

  const requestedTool =
    getHeader(httpHeaders, "x-ar-requested-tool")?.trim() ??
    pickFirst(["x-ar-requested-tool", "requested_tool"]) ??
    null;

  const argsHash =
    getHeader(httpHeaders, "x-ar-args-hash")?.trim() ??
    pickFirst(["x-ar-args-hash", "args_hash"]) ??
    null;

  let requestedToolArguments: Record<string, unknown> | null = null;
  for (const map of candidateMaps) {
    if (isRecord(map.requested_tool_arguments)) {
      requestedToolArguments = map.requested_tool_arguments;
      break;
    }
    if (isRecord(map.tool_arguments)) {
      requestedToolArguments = map.tool_arguments;
      break;
    }
  }

  const gatewayKey =
    getHeader(httpHeaders, "x-ar-gateway-key")?.trim() ??
    asString(contextExtensions["x-ar-gateway-key"]) ??
    "";

  const explicitModeDToken =
    getHeader(httpHeaders, "x-ar-authorization-token")?.trim() ??
    getHeader(httpHeaders, "x-ar-wag-token")?.trim() ??
    pickFirst(["x-ar-authorization-token", "x-ar-wag-token", "authorization_token"]) ??
    null;
  const rawAuthorizationToken =
    explicitModeDToken ?? getHeader(httpHeaders, "authorization") ?? null;
  const gatewayResourceUri =
    getHeader(httpHeaders, "x-ar-gateway-resource-uri")?.trim() ??
    pickFirst(["x-ar-gateway-resource-uri", "gateway_resource_uri"]) ??
    null;

  return {
    gatewayKey,
    signals: {
      callerSub,
      callerScopes,
      originalPath,
      modeBCandidates: Array.from(modeBSet),
      headerAgentId: getHeader(httpHeaders, "x-agent-id")?.trim() ?? null,
      rawAgentToken: getHeader(httpHeaders, "x-agent-token") ?? null,
      rawStepupToken: getHeader(httpHeaders, "x-stepup-token") ?? null,
      rawAuthorizationToken,
      explicitAuthorizationToken: Boolean(explicitModeDToken),
      gatewayResourceUri,
      argsHash,
      requestedTool,
      requestedToolArguments,
      targetSlug,
    },
  };
}

function toGrpcHeaderOptions(
  result: EvaluatePolicyResult,
): Array<{ header: { key: string; value: string }; append: { value: boolean } }> {
  return Object.entries(buildExtAuthzHeaders(result)).map(([key, value]) => ({
    header: { key, value },
    append: { value: false },
  }));
}

export interface GrpcServerDeps {
  config: SidecarConfig;
  jwksVerifier: JwksVerifier;
  snapshotSync: SnapshotSyncManager;
  auditShipper: AuditShipper;
}

export interface RunningGrpcServer {
  server: grpc.Server;
  close: () => Promise<void>;
}

/**
 * Starts the Envoy v3 gRPC `envoy.service.auth.v3.Authorization/Check` server,
 * preserving `google.protobuf.BoolValue` headers and camelCase `Struct`
 * `dynamic_metadata` encoding for `agentgateway v1.8.1`.
 */
export async function startGrpcServer(
  deps: GrpcServerDeps,
): Promise<RunningGrpcServer> {
  const { config, jwksVerifier, snapshotSync, auditShipper } = deps;
  const dirname = path.dirname(fileURLToPath(import.meta.url));
  const protoPath = path.resolve(dirname, "../envoy_ext_authz.proto");

  const packageDef = protoLoader.loadSync(protoPath, {
    keepCase: true,
    longs: String,
    enums: String,
    defaults: true,
    oneofs: true,
  });

  const proto = grpc.loadPackageDefinition(packageDef) as unknown as {
    envoy: {
      service: {
        auth: {
          v3: {
            Authorization: {
              service: grpc.ServiceDefinition;
            };
          };
        };
      };
    };
  };

  async function handleCheck(
    call: grpc.ServerUnaryCall<CheckRequest, unknown>,
    callback: grpc.sendUnaryData<unknown>,
  ): Promise<void> {
    const { gatewayKey, signals } = extractGrpcRequestSignals(
      call.request,
      config,
    );

    if (
      config.gatewaySharedKey &&
      (!gatewayKey || !timingSafeEqualStrings(gatewayKey, config.gatewaySharedKey))
    ) {
      callback(null, {
        status: { code: 7, message: "denied" },
        denied_response: {
          status: { code: 401 },
          body: JSON.stringify({
            error: "unauthorized_gateway",
            code: "unauthorized_gateway",
            message: "Missing or invalid gateway key.",
          }),
        },
      });
      return;
    }

    const state = snapshotSync.getSnapshotState();
    if (!state.ready || !state.snapshot) {
      callback({
        code: grpc.status.UNAVAILABLE,
        message: state.stale
          ? "Policy snapshot stale; failing closed."
          : "Policy snapshot not ready; failing closed.",
      });
      return;
    }

    const { result, targetSlug, requestedTool } =
      await evaluateExtAuthzSignals({
        snapshot: state.snapshot,
        signals,
        jwksVerifier,
      });

    auditShipper.enqueueDecision({
      result,
      targetSlug,
      requestedTool,
    });

    const metadataPayload = toExtAuthzMetadata(result);
    const headerOptions = toGrpcHeaderOptions(result);

    if (result.status_code !== 200) {
      callback(null, {
        status: { code: 7, message: "denied" },
        denied_response: {
          status: { code: 403 },
          headers: headerOptions,
          body: JSON.stringify(metadataPayload),
        },
      });
      return;
    }

    callback(null, {
      status: { code: 0, message: "ok" },
      ok_response: {
        headers: headerOptions,
      },
      dynamic_metadata: encodeProtoStruct(
        metadataPayload as unknown as Record<string, unknown>,
      ),
    });
  }

  const server = new grpc.Server();
  server.addService(proto.envoy.service.auth.v3.Authorization.service, {
    Check(
      call: grpc.ServerUnaryCall<CheckRequest, unknown>,
      callback: grpc.sendUnaryData<unknown>,
    ) {
      void handleCheck(call, callback).catch((err: unknown) => {
        console.error(
          JSON.stringify({
            scope: "sidecar.grpc",
            event: "grpc_check_failed",
            error: err instanceof Error ? err.message : "internal_error",
          }),
        );
        callback({
          code: grpc.status.INTERNAL,
          message: "Internal sidecar evaluation error",
        });
      });
    },
  });

  const bindAddress = `${config.grpcHost}:${config.grpcPort}`;
  return await new Promise<RunningGrpcServer>((resolve, reject) => {
    server.bindAsync(
      bindAddress,
      grpc.ServerCredentials.createInsecure(),
      (err, boundPort) => {
        if (err) {
          reject(err);
          return;
        }
        console.log(
          JSON.stringify({
            scope: "sidecar.grpc",
            event: "grpc_listening",
            host: config.grpcHost,
            port: boundPort,
          }),
        );
        resolve({
          server,
          close: () =>
            new Promise<void>((res) => {
              server.tryShutdown((shutdownErr) => {
                if (shutdownErr) {
                  server.forceShutdown();
                }
                res();
              });
            }),
        });
      },
    );
  });
}
