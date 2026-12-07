export { formatHookResponse, parseHookStdinPayload } from "./adapters.js";
export { extractVirtualToolCalls } from "./command-extractors.js";
export {
  evaluateShellHookCommand,
  type EvaluateShellHookOptions,
} from "./evaluator.js";
export {
  buildHookRunCommandString,
  installClientHooks,
  resolveHookConfigPath,
  uninstallClientHooks,
  type HookInstallResult,
} from "./installer.js";
export {
  parseShellCommand,
  type ParsedSimpleCommand,
  type ShellParseResult,
} from "./shell-parser.js";
export type {
  FormattedHookResponse,
  HookClientKind,
  HookClientOption,
  HookInstallClientOption,
  HookSegmentEvaluation,
  HookVerdict,
  NormalizedHookInput,
  VirtualToolCall,
} from "./types.js";
