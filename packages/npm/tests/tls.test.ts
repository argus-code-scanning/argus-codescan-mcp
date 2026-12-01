import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { runNativeSast } from "../src/scanners/native-sast.js";

// Same cases as argus-languages tests/test_tls_rules.py (#195).
const TLS_IDS = new Set([
  "py-tls-verify-disabled",
  "py-ssl-unverified-context",
  "js-tls-reject-unauthorized-off",
  "java-trust-all-hostnames",
  "java-trust-all-manager",
  "csharp-tls-validation-off",
  "php-tls-verify-disabled",
  "ruby-tls-verify-none",
]);

async function ids(name: string, code: string): Promise<string[]> {
  const dir = mkdtempSync(join(tmpdir(), "argus-tls-"));
  writeFileSync(join(dir, name), `${code}\n`);
  return (await runNativeSast(dir)).findings.map((f) => f.ruleId ?? "").filter((id) => TLS_IDS.has(id));
}

describe("TLS certificate verification turned off (#195)", () => {
  it.each([
    ["client.py", "requests.get(url, verify=False)", "py-tls-verify-disabled"],
    ["client.py", "ctx.verify_mode = ssl.CERT_NONE", "py-ssl-unverified-context"],
    ["api.js", "const agent = new https.Agent({ rejectUnauthorized: false });", "js-tls-reject-unauthorized-off"],
    ["api.ts", 'process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";', "js-tls-reject-unauthorized-off"],
    ["Http.java", "builder.setSSLHostnameVerifier(NoopHostnameVerifier.INSTANCE);", "java-trust-all-hostnames"],
    ["Http.kt", "builder.hostnameVerifier { _, _ -> true }", "java-trust-all-hostnames"],
    [
      "TrustAll.java",
      "class TrustAll implements X509TrustManager {\n  public void checkServerTrusted(X509Certificate[] chain, String authType) {\n  }\n}",
      "java-trust-all-manager",
    ],
    [
      "Client.cs",
      "handler.ServerCertificateCustomValidationCallback = (msg, cert, chain, errors) => true;",
      "csharp-tls-validation-off",
    ],
    ["api.php", "<?php curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);", "php-tls-verify-disabled"],
    ["api.rb", "http.verify_mode = OpenSSL::SSL::VERIFY_NONE", "ruby-tls-verify-none"],
  ])("%s: flags %s", async (name, code, rule) => {
    expect(await ids(name, code)).toContain(rule);
  });

  it.each([
    ["client.py", 'requests.get(url, verify=os.environ["CA_BUNDLE"])'],
    ["client.py", "claims = jwt.decode(token, verify=False)"],
    ["client.py", "if ctx.verify_mode == ssl.CERT_NONE:"],
    ["api.ts", 'if (process.env.NODE_TLS_REJECT_UNAUTHORIZED === "0") warn();'],
    ["Http.java", "import org.apache.http.conn.ssl.NoopHostnameVerifier;"],
    ["api.php", "<?php curl_setopt($ch, CURLOPT_SSL_VERIFYHOST, 2);"],
    ["web.php", "<?php Auth::routes(['verify' => false]);"],
    ["api.rb", "raise 'insecure' if http.verify_mode == OpenSSL::SSL::VERIFY_NONE"],
  ])("%s: ignores %s", async (name, code) => {
    expect(await ids(name, code)).toEqual([]);
  });
});
