"""IIS web.config, Tomcat and Caddy checks (#376)."""

from pathlib import Path

from argus_languages import scan_directory
from argus_languages.discover import classify_file

RULE_IDS = {
    "iis-detailed-errors",
    "iis-debug-compilation",
    "iis-directory-browse",
    "tomcat-default-credentials",
    "tomcat-manager-exposed",
    "caddy-browse",
}

WEB_CONFIG = """\
<configuration>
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
"""

WEB_CONFIG_SAFE = """\
<configuration>
  <system.web>
    <customErrors mode="RemoteOnly" defaultRedirect="error.html" />
    <compilation debug="false" />
  </system.web>
  <system.webServer>
    <httpErrors errorMode="DetailedLocalOnly" />
    <directoryBrowse enabled="false" />
  </system.webServer>
</configuration>
"""

RELEASE_TRANSFORM = """\
<configuration xmlns:xdt="http://schemas.microsoft.com/XML-Document-Transform">
  <system.web>
    <compilation xdt:Transform="RemoveAttributes(debug)" />
    <customErrors mode="Off" xdt:Transform="Replace" />
  </system.web>
</configuration>
"""

TOMCAT_USERS = """\
<tomcat-users xmlns="http://tomcat.apache.org/xml" version="1.0">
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
"""

MANAGER_CONTEXT_DEFAULT = """\
<Context antiResourceLocking="false" privileged="true" >
  <Valve className="org.apache.catalina.valves.RemoteAddrValve"
         allow="127\\.\\d+\\.\\d+\\.\\d+|::1|0:0:0:0:0:0:0:1" />
</Context>
"""

MANAGER_CONTEXT_OPEN = """\
<Context antiResourceLocking="false" privileged="true" >
  <Valve className="org.apache.catalina.valves.RemoteAddrValve" allow=".*" />
</Context>
"""

# Tomcat 10.1+ ships a RemoteCIDRValve instead.
MANAGER_CONTEXT_CIDR_DEFAULT = """\
<Context antiResourceLocking="false" privileged="true" ignoreAnnotations="true">
  <Valve className="org.apache.catalina.valves.RemoteCIDRValve"
         allow="127.0.0.0/8,::1/128" />
</Context>
"""

MANAGER_CONTEXT_CIDR_OPEN = """\
<Context antiResourceLocking="false" privileged="true" ignoreAnnotations="true">
  <Valve className="org.apache.catalina.valves.RemoteCIDRValve" allow="0.0.0.0/0,::/0" />
</Context>
"""

MANAGER_CONTEXT_REMOVED = """\
<Context antiResourceLocking="false" privileged="true" >
<!--
  <Valve className="org.apache.catalina.valves.RemoteAddrValve"
         allow="127\\.\\d+\\.\\d+\\.\\d+|::1|0:0:0:0:0:0:0:1" />
-->
</Context>
"""

CADDYFILE = """\
example.com {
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
"""


def _write(root: Path, rel: str, text: str) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf8")


def _findings(root: Path) -> list[tuple[str, str, int, str]]:
    return sorted(
        (f.file.replace("\\", "/"), f.rule_id, f.line, f.severity.value)
        for f in scan_directory(root).findings
        if f.rule_id in RULE_IDS
    )


def test_iis_web_config(tmp_path: Path) -> None:
    _write(tmp_path, "site/web.config", WEB_CONFIG)
    _write(tmp_path, "safe/web.config", WEB_CONFIG_SAFE)
    _write(tmp_path, "site/web.Release.config", RELEASE_TRANSFORM)
    _write(tmp_path, "site/web.Debug.config", WEB_CONFIG)
    _write(tmp_path, "site/settings.xml", WEB_CONFIG)

    assert _findings(tmp_path) == [
        ("site/web.Release.config", "iis-detailed-errors", 4, "medium"),
        ("site/web.config", "iis-debug-compilation", 4, "medium"),
        ("site/web.config", "iis-detailed-errors", 3, "medium"),
        ("site/web.config", "iis-detailed-errors", 10, "medium"),
        ("site/web.config", "iis-directory-browse", 12, "medium"),
    ]


def test_tomcat_users(tmp_path: Path) -> None:
    _write(tmp_path, "conf/tomcat-users.xml", TOMCAT_USERS)

    assert _findings(tmp_path) == [
        ("conf/tomcat-users.xml", "tomcat-default-credentials", 7, "critical"),
        ("conf/tomcat-users.xml", "tomcat-default-credentials", 8, "critical"),
        ("conf/tomcat-users.xml", "tomcat-default-credentials", 9, "critical"),
        ("conf/tomcat-users.xml", "tomcat-manager-exposed", 8, "high"),
        ("conf/tomcat-users.xml", "tomcat-manager-exposed", 12, "high"),
    ]


def test_tomcat_manager_remote_addr_valve(tmp_path: Path) -> None:
    _write(tmp_path, "default/webapps/manager/META-INF/context.xml", MANAGER_CONTEXT_DEFAULT)
    _write(tmp_path, "open/webapps/manager/META-INF/context.xml", MANAGER_CONTEXT_OPEN)
    _write(tmp_path, "cidr/webapps/manager/META-INF/context.xml", MANAGER_CONTEXT_CIDR_DEFAULT)
    _write(tmp_path, "cidr-open/webapps/manager/META-INF/context.xml", MANAGER_CONTEXT_CIDR_OPEN)
    _write(tmp_path, "removed/webapps/host-manager/META-INF/context.xml", MANAGER_CONTEXT_REMOVED)
    _write(tmp_path, "removed/conf/Catalina/localhost/manager.xml", MANAGER_CONTEXT_REMOVED)
    # An application's own context.xml has no reason to carry the manager's valve.
    _write(tmp_path, "app/META-INF/context.xml", MANAGER_CONTEXT_REMOVED)

    assert _findings(tmp_path) == [
        ("cidr-open/webapps/manager/META-INF/context.xml", "tomcat-manager-exposed", 2, "high"),
        ("open/webapps/manager/META-INF/context.xml", "tomcat-manager-exposed", 2, "high"),
        ("removed/conf/Catalina/localhost/manager.xml", "tomcat-manager-exposed", 1, "high"),
        (
            "removed/webapps/host-manager/META-INF/context.xml",
            "tomcat-manager-exposed",
            1,
            "high",
        ),
    ]


def test_caddy_browse(tmp_path: Path) -> None:
    _write(tmp_path, "Caddyfile", CADDYFILE)
    _write(tmp_path, "sites/files.caddyfile", CADDYFILE)

    assert _findings(tmp_path) == [
        ("Caddyfile", "caddy-browse", 3, "medium"),
        ("Caddyfile", "caddy-browse", 6, "medium"),
        ("sites/files.caddyfile", "caddy-browse", 3, "medium"),
        ("sites/files.caddyfile", "caddy-browse", 6, "medium"),
    ]


def test_web_server_files_only_get_their_own_rules(tmp_path: Path) -> None:
    root = tmp_path
    assert classify_file(root / "web.config", root, "") == "iis-config"
    assert classify_file(root / "Web.Release.config", root, "") == "iis-config"
    assert classify_file(root / "web.Debug.config", root, "") is None
    assert classify_file(root / "conf/tomcat-users.xml", root, "") == "tomcat-config"
    assert classify_file(root / "app/META-INF/context.xml", root, "") is None
    assert classify_file(root / "Caddyfile", root, "") == "caddy-config"
    # Generic code rules don't run on these files: a password in tomcat-users.xml is reported
    # once, by the Tomcat rule, not again as a hard-coded secret.
    _write(tmp_path, "conf/tomcat-users.xml", TOMCAT_USERS)
    other = [
        f.rule_id
        for f in scan_directory(tmp_path).findings
        if f.rule_id not in RULE_IDS and f.file.endswith("tomcat-users.xml")
    ]
    assert other == []
