/**
 * argus-scan npm package
 *
 * This package provides utilities to locate, spawn, and interact with
 * the argus-scan Python MCP server from Node.js environments.
 */

export {
  resolvePythonMcpCommand,
  spawnPythonMcpServer,
  checkPythonServerAvailable,
  type PythonServerOptions,
} from "./python-bridge.js";

export { getMcpServerConfig, type McpServerConfig } from "./config.js";

/** Package version */
export const VERSION = "0.4.0";

export { runScanCli } from "./scan-cli.js";
export { runNpmAuditSca } from "./scanners/sca.js";
export { checkTerraformFile, runTerraformDependencyCheck } from "./scanners/terraform-deps.js";
export { runOsvDependencyCheck } from "./scanners/osv-deps.js";
export type { Finding, ScanReport, ScanResult } from "./scanners/types.js";

// Runtime guards (also available as "argus-codescan/guard").
export { scanPrompt, scanDataLeakage, scanAndSanitizeImage, promptGuard, redactResponses, imageGuard } from "./guard/index.js";
