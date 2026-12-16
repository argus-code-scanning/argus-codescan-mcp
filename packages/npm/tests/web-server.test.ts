import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join, sep } from "node:path";
import { expect, test } from "vitest";
import { runNativeSast } from "../src/scanners/native-sast.js";

// IIS web.config, Tomcat and Caddy checks (#376); same samples as the argus-languages tests.
const RULE_IDS = new Set([
  "iis-detailed-errors",
  "iis-debug-compilation",
  "iis-directory-browse",
  "tomcat-default-credentials",
  "tomcat-manager-exposed",
  "caddy-browse",
]);

const WEB_CONFIG = `<configuration>
  <system.web>
    <customErrors mode="Off" />
    <compilation debug="true" targetFramework="4.8" />
    <!--
    <customErrors mode="Off" />
    -->
  </system.web>
  <system.webServer>
    <httpErrors
        errorMode="Detailed" />
    <directoryBrowse enabled="true" />
  </system.webServer>
</configuration>
`;

const WEB_CONFIG_SAFE = `<configuration>
  <system.web>
    <customErrors mode="RemoteOnly" defaultRedirect="error.html" />
    <compilation debug="false" />
  </system.web>
  <system.webServer>
    <httpErrors errorMode="DetailedLocalOnly" />
    <directoryBrowse enabled="false" />
  </system.webServer>
</configuration>
`;

const RELEASE_TRANSFORM = `<configuration xmlns:xdt="http://schemas.microsoft.com/XML-Document-Transform">
  <system.web>
    <compilation xdt:Transform="RemoveAttributes(debug)" />
    <customErrors mode="Off" xdt:Transform="Replace" />
  </system.web>
</configuration>
`;

const TOMCAT_USERS = `<tomcat-users xmlns="http://tomcat.apache.org/xml" version="1.0">
<!--
  <role rolename="tomcat"/>
  <user username="tomcat" password="<must-be-changed>" roles="tomcat"/>
  <user username="role1" password="role1" roles="role1"/>
-->
  <user username="tomcat" password="tomcat" roles="tomcat"/>
  <user username="admin" password="" roles="manager-gui,admin-gui"/>
  <user password="role1"
        username="role1" roles="role1"/>
  <user username="deployer" password="x7#Kq9!vLz2w" roles="manager-script"/>
  <user username="ops" password="x7#Kq9!vLz2w" roles="manager-gui"/>
</tomcat-users>
`;

const MANAGER_CONTEXT_DEFAULT = `<Context antiResourceLocking="false" privileged="true" >
  <Valve className="org.apache.catalina.valves.RemoteAddrValve"
         allow="127\\.\\d+\\.\\d+\\.\\d+|::1|0:0:0:0:0:0:0:1" />
</Context>
`;

const MANAGER_CONTEXT_OPEN = `<Context antiResourceLocking="false" privileged="true" >
  <Valve className="org.apache.catalina.valves.RemoteAddrValve" allow=".*" />
</Context>
`;

// Tomcat 10.1+ ships a RemoteCIDRValve instead.
const MANAGER_CONTEXT_CIDR_DEFAULT = `<Context antiResourceLocking="false" privileged="true" ignoreAnnotations="true">
  <Valve className="org.apache.catalina.valves.RemoteCIDRValve"
         allow="127.0.0.0/8,::1/128" />
</Context>
`;

const MANAGER_CONTEXT_CIDR_OPEN = `<Context antiResourceLocking="false" privileged="true" ignoreAnnotations="true">
  <Valve className="org.apache.catalina.valves.RemoteCIDRValve" allow="0.0.0.0/0,::/0" />
</Context>
`;

const MANAGER_CONTEXT_REMOVED = `<Context antiResourceLocking="false" privileged="true" >
<!--
  <Valve className="org.apache.catalina.valves.RemoteAddrValve"
         allow="127\\.\\d+\\.\\d+\\.\\d+|::1|0:0:0:0:0:0:0:1" />
-->
</Context>
`;

const CADDYFILE = `example.com {
\troot * /srv
\tfile_server browse
}
files.example.com {
\tfile_server {
\t\thide .git
\t\tbrowse
\t}
}
static.example.com {
\tfile_server
\t# file_server browse
}
`;

async function scan(files: Record<string, string>): Promise<Array<[string, string, number, string]>> {
  const root = await mkdtemp(join(tmpdir(), "argus-web-server-"));
  try {
    for (const [rel, text] of Object.entries(files)) {
      const path = join(root, ...rel.split("/"));
      await mkdir(dirname(path), { recursive: true });
      await writeFile(path, text);
    }
    const { findings } = await runNativeSast(root);
    return findings
      .filter((f) => RULE_IDS.has(f.ruleId ?? ""))
      .map((f): [string, string, number, string] => [
        (f.file ?? "").split(sep).join("/"), f.ruleId ?? "", f.line ?? 0, f.severity,
      ])
      .sort((a, b) => a.join("|").localeCompare(b.join("|")));
  } finally {
    await rm(root, { recursive: true, force: true });
  }
}

test("checks IIS web.config and its release transforms, not web.Debug.config", async () => {
  expect(await scan({
    "site/web.config": WEB_CONFIG,
    "safe/web.config": WEB_CONFIG_SAFE,
    "site/web.Release.config": RELEASE_TRANSFORM,
    "site/web.Debug.config": WEB_CONFIG,
    "site/settings.xml": WEB_CONFIG,
  })).toEqual([
    ["site/web.config", "iis-debug-compilation", 4, "moderate"],
    ["site/web.config", "iis-detailed-errors", 10, "moderate"],
    ["site/web.config", "iis-detailed-errors", 3, "moderate"],
    ["site/web.config", "iis-directory-browse", 12, "moderate"],
    ["site/web.Release.config", "iis-detailed-errors", 4, "moderate"],
  ]);
});

test("checks Tomcat users, skipping the commented-out examples", async () => {
  expect(await scan({ "conf/tomcat-users.xml": TOMCAT_USERS })).toEqual([
    ["conf/tomcat-users.xml", "tomcat-default-credentials", 7, "critical"],
    ["conf/tomcat-users.xml", "tomcat-default-credentials", 8, "critical"],
    ["conf/tomcat-users.xml", "tomcat-default-credentials", 9, "critical"],
    ["conf/tomcat-users.xml", "tomcat-manager-exposed", 12, "high"],
    ["conf/tomcat-users.xml", "tomcat-manager-exposed", 8, "high"],
  ]);
});

test("checks the manager apps' RemoteAddrValve", async () => {
  expect(await scan({
    "default/webapps/manager/META-INF/context.xml": MANAGER_CONTEXT_DEFAULT,
    "open/webapps/manager/META-INF/context.xml": MANAGER_CONTEXT_OPEN,
    "cidr/webapps/manager/META-INF/context.xml": MANAGER_CONTEXT_CIDR_DEFAULT,
    "cidr-open/webapps/manager/META-INF/context.xml": MANAGER_CONTEXT_CIDR_OPEN,
    "removed/webapps/host-manager/META-INF/context.xml": MANAGER_CONTEXT_REMOVED,
    "removed/conf/Catalina/localhost/manager.xml": MANAGER_CONTEXT_REMOVED,
    // An application's own context.xml has no reason to carry the manager's valve.
    "app/META-INF/context.xml": MANAGER_CONTEXT_REMOVED,
  })).toEqual([
    ["cidr-open/webapps/manager/META-INF/context.xml", "tomcat-manager-exposed", 2, "high"],
    ["open/webapps/manager/META-INF/context.xml", "tomcat-manager-exposed", 2, "high"],
    ["removed/conf/Catalina/localhost/manager.xml", "tomcat-manager-exposed", 1, "high"],
    ["removed/webapps/host-manager/META-INF/context.xml", "tomcat-manager-exposed", 1, "high"],
  ]);
});

test("checks Caddy file_server browse, inline and in a block", async () => {
  expect(await scan({ "Caddyfile": CADDYFILE, "sites/files.caddyfile": CADDYFILE })).toEqual([
    ["Caddyfile", "caddy-browse", 3, "moderate"],
    ["Caddyfile", "caddy-browse", 6, "moderate"],
    ["sites/files.caddyfile", "caddy-browse", 3, "moderate"],
    ["sites/files.caddyfile", "caddy-browse", 6, "moderate"],
  ]);
});

test("web server configs only get their own rules", async () => {
  const root = await mkdtemp(join(tmpdir(), "argus-web-server-"));
  try {
    await mkdir(join(root, "conf"));
    await writeFile(join(root, "conf", "tomcat-users.xml"), TOMCAT_USERS);
    const { findings } = await runNativeSast(root);
    expect(findings.filter((f) => !RULE_IDS.has(f.ruleId ?? "")).map((f) => f.ruleId)).toEqual([]);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});
